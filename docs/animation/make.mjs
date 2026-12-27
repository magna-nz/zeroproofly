// Makes ../how-it-works.gif and ../how-it-works.png from how-it-works.html, and ../../src/nuget/icon.png from ../mark.svg.
//
//   node docs/animation/make.mjs
//
// Needs Node 22 or later, Google Chrome and ffmpeg. Set CHROME or FFMPEG if they are somewhere unusual. It downloads nothing.
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const chrome = process.env.CHROME ?? (process.platform === 'darwin' ? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' : 'google-chrome');
const ffmpeg = process.env.FFMPEG ?? 'ffmpeg';
const here = fileURLToPath(new URL('.', import.meta.url));
const docs = join(here, '..');
const framesPerSecond = 12.5; // GIF times are in hundredths of a second, so this is exactly 8 of them.
const maxBytes = 2_000_000;

const work = mkdtempSync(join(tmpdir(), 'zeroproofly-animation-'));
const browser = spawn(chrome, ['--headless', '--disable-gpu', '--hide-scrollbars', '--force-color-profile=srgb', '--remote-debugging-port=0', `--user-data-dir=${join(work, 'chrome')}`, 'about:blank'],
  { stdio: ['ignore', 'ignore', 'pipe'] });
try {
  const address = await new Promise((resolve, reject) => {
    let said = '';
    browser.stderr.on('data', data => {
      said += data;
      const found = said.match(/DevTools listening on ws:\/\/([^/]+)\//);
      if (found) resolve(found[1]);
    });
    browser.on('error', reject);
    browser.on('exit', () => reject(new Error(`Chrome stopped. ${said}`)));
  });

  const page = (await (await fetch(`http://${address}/json/list`)).json()).find(target => target.type === 'page');
  const socket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  const waiting = new Map();
  let lastId = 0, loaded = () => {};
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.method === 'Page.loadEventFired') loaded();
    const caller = waiting.get(message.id);
    waiting.delete(message.id);
    if (caller) message.error ? caller.reject(new Error(message.error.message)) : caller.resolve(message.result);
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    waiting.set(++lastId, { resolve, reject });
    socket.send(JSON.stringify({ id: lastId, method, params }));
  });
  const run = async expression => {
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, returnByValue: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  };
  const open = async (url, width, height, scale) => {
    await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile: false });
    const done = new Promise(resolve => { loaded = resolve; });
    // By way of an empty page, because a new part after the # alone does not load the page again.
    await send('Page.navigate', { url: 'about:blank' });
    await done;
    const again = new Promise(resolve => { loaded = resolve; });
    await send('Page.navigate', { url });
    await again;
  };
  const picture = async () => Buffer.from((await send('Page.captureScreenshot', { format: 'png' })).data, 'base64');
  await send('Page.enable');

  // The package icon. nuget.org shows it at up to 128 pixels.
  await open(pathToFileURL(join(docs, 'mark.svg')).href, 64, 64, 2);
  await send('Emulation.setDefaultBackgroundColorOverride', { color: { r: 0, g: 0, b: 0, a: 0 } });
  writeFileSync(join(here, '../../src/nuget/icon.png'), await picture());
  await send('Emulation.setDefaultBackgroundColorOverride');

  // The still picture, twice as large so that it is sharp on any screen.
  const source = pathToFileURL(join(here, 'how-it-works.html')).href;
  await open(`${source}#still`, 960, 540, 2);
  writeFileSync(join(work, 'still.png'), await picture());
  execFileSync(ffmpeg, ['-v', 'error', '-y', '-i', join(work, 'still.png'), '-vf', 'split[a][b];[a]palettegen=max_colors=128:stats_mode=full[p];[b][p]paletteuse=dither=none', join(docs, 'how-it-works.png')]);

  await open(`${source}#frames`, 960, 540, 1);
  const count = Math.round(await run('animation.end') * framesPerSecond);
  let drawn = '', image;
  for (let i = 0; i < count; i++) {
    const now = await run(`animation.draw(${i / framesPerSecond}); document.getElementById('stage').innerHTML`);
    if (now !== drawn) image = await picture(); // Most frames only hold still.
    drawn = now;
    writeFileSync(join(work, `${String(i).padStart(4, '0')}.png`), image);
  }
  const gif = join(docs, 'how-it-works.gif');
  // One set of colours for the whole animation and no dithering, so that whatever does not move costs nothing.
  execFileSync(ffmpeg, ['-v', 'error', '-y', '-framerate', String(framesPerSecond), '-i', join(work, '%04d.png'),
    '-vf', 'split[a][b];[a]palettegen=max_colors=128:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle', '-loop', '0', gif]);
  const { size } = statSync(gif);
  console.log(`how-it-works.gif: ${count} frames, ${count / framesPerSecond} seconds, ${Math.round(size / 1000)} KB`);
  if (size > maxBytes) throw new Error('The GIF is over 2 MB.');
  console.log(`icon.png: ${readFileSync(join(here, '../../src/nuget/icon.png')).length} bytes`);
  socket.close();
} finally {
  const ended = new Promise(resolve => browser.exitCode === null ? browser.once('exit', resolve) : resolve());
  browser.kill();
  await ended;
  rmSync(work, { recursive: true, force: true, maxRetries: 5 });
}

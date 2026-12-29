// Tests the message diagram on how-it-works.html: node .github/scripts/test-site.mjs
// A pretend page runs the real docs/site.js, with the steps and links of the real page. It has only the parts of a browser that the script
// uses, and a simple layout. Real browsers are checked by hand.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const docs = new URL("../../docs/", import.meta.url);
const script = readFileSync(new URL("site.js", docs), "utf8");
const html = readFileSync(new URL("how-it-works.html", docs), "utf8");
const found = [...html.matchAll(/<div class="seq-panel" id="(step-\d+)">([\s\S]*?)<\/div>\n<\/li>/g)]
  .map(([, id, text]) => ({ id, links: [...text.matchAll(/href="(#step-\d+)"/g)].map(m => m[1]) }));
assert.equal(found.length, 10);

const Row = 60, Text = 600, Screen = 700, Top = 1000; // Pixels. The diagram starts 1000 down the page.

function openPage({ wide = false, hash = "", historyFails = false } = {}) {
  const page = { scroll: 0, focused: null, entries: [hash], failed: 0 };
  class Element {
    constructor(classes = "", hash = "") {
      this.hash = hash; this.names = new Set(classes.split(" ").filter(Boolean)); this.attributes = {}; this.listeners = {};
      this.classList = {
        add: name => this.names.add(name), contains: name => this.names.has(name),
        toggle: (name, on) => on ? this.names.add(name) : this.names.delete(name),
      };
    }
    setAttribute(name, value) { this.attributes[name] = value; }
    removeAttribute(name) { delete this.attributes[name]; }
    addEventListener(name, listener) { this.listeners[name] = listener; }
    appendChild(child) { child.parent = this; }
    focus() { page.focused = this; }
    closest() { return this; }
    getBoundingClientRect() { return this.place(); }
  }
  const at = (left, right, top, height) => ({ left, right, top: top - page.scroll, bottom: top - page.scroll + height });
  const steps = found.map(({ id }) => new Element("seq-step", `#${id}`));
  const opened = () => panels.findIndex(p => p.names.has("seq-open"));
  const panels = found.map(({ id, links }) => {
    const panel = new Element("seq-panel");
    Object.assign(panel, { id, links: links.map(link => new Element("", link)), heading: new Element() });
    panel.querySelector = () => panel.heading;
    panel.querySelectorAll = selector => selector === "pre" ? [] : panel.links;
    return panel;
  });
  steps.forEach((step, i) => step.place = () => at(0, 400, Top + i * Row + (!wide && opened() >= 0 && opened() < i ? Text : 0), Row));
  // Beside the steps it is sticky: 72 below the top of the screen, but never past either end of the diagram.
  panels.forEach((panel, i) => panel.place = () => wide
    ? at(430, 800, Math.max(Top, Math.min(page.scroll + 72, Top + Math.max(10 * Row, Text) - Text)), Text)
    : at(0, 400, Top + (i + 1) * Row, Text));
  const seq = new Element("seq");
  seq.querySelectorAll = () => steps;
  const buttons = [];
  const listeners = {};
  const location = { get hash() { return page.entries.at(-1); } };
  const change = push => (_, __, address) => {
    if (historyFails) { page.failed++; throw new Error("SecurityError"); }
    if (push) page.entries.push(address); else page.entries[page.entries.length - 1] = address;
  };
  const window = {
    location, innerHeight: Screen, history: { replaceState: change(false), pushState: change(true) },
    scrollBy: (_, y) => { page.scroll += y; }, addEventListener: (name, listener) => { listeners[name] = listener; },
    matchMedia: () => ({ matches: true }),
  };
  const document = {
    querySelector: selector => selector === ".seq" ? seq : null, querySelectorAll: () => [], addEventListener() {},
    getElementById: id => panels.find(p => p.id === id),
    createElement: name => { const made = new Element(); if (name === "button") buttons.push(made); return made; },
  };
  vm.runInNewContext(script, { window, document });
  const click = (target, keys = {}) => {
    const event = { target, prevented: false, preventDefault() { this.prevented = true; }, ...keys };
    seq.listeners.click(event);
    return event;
  };
  return Object.assign(page, {
    seq, steps, panels, buttons, click,
    step: n => steps[n - 1], panel: n => panels[n - 1],
    press: label => { const button = buttons.find(b => b.textContent === label); assert.ok(!button.disabled); button.listeners.click(); },
    goBack: () => { page.entries.pop(); listeners.hashchange(); },
    // Exactly one step is open, and everything that says so agrees.
    open() {
      const numbers = list => list.flatMap((yes, i) => yes ? [i + 1] : []);
      const [n, ...more] = numbers(panels.map(p => p.names.has("seq-open")));
      assert.deepEqual(more, []);
      assert.deepEqual(numbers(steps.map(s => s.names.has("seq-open"))), [n]);
      assert.deepEqual(numbers(steps.map(s => s.attributes["aria-expanded"] === "true")), [n]);
      return n;
    },
    textTop: () => panels[opened()].place().top,
  });
}

const tests = {
  "opens one step, without moving the page"() {
    const page = openPage();
    assert.equal(page.open(), 4);
    assert.ok(page.seq.names.has("seq-on"));
    assert.equal(page.scroll, 0);
    assert.deepEqual(page.entries, [""]);
  },
  "a link to a step from outside opens it, on the screen"() {
    for (const wide of [false, true]) {
      const page = openPage({ wide, hash: "#step-7" });
      assert.equal(page.open(), 7);
      assert.ok(page.textTop() >= 64 && page.textTop() <= Screen - 200, `${page.textTop()}`);
    }
  },
  "another address opens the usual step"() {
    const page = openPage({ hash: "#who-learns" });
    assert.equal(page.open(), 4);
    assert.equal(page.scroll, 0);
  },
  "Back and Next move one step, and the address follows"() {
    const page = openPage();
    page.press("Next step");
    assert.deepEqual([page.open(), page.entries], [5, ["#step-5"]]);
    assert.equal(page.focused, page.panel(5).heading);
    page.press("Back");
    page.press("Back");
    assert.deepEqual([page.open(), page.entries], [3, ["#step-3"]]);
  },
  "there is nothing before the first step or after the last"() {
    const page = openPage();
    const [back, next] = page.buttons;
    page.click(page.step(1));
    assert.deepEqual([back.disabled, next.disabled], [true, false]);
    page.click(page.step(10));
    assert.deepEqual([back.disabled, next.disabled], [false, true]);
  },
  "the browser's back button returns from a link in the text"() {
    const page = openPage();
    page.click(page.panel(4).links.find(link => link.hash === "#step-3"));
    assert.deepEqual([page.open(), page.entries], [3, ["#step-4", "#step-3"]]);
    assert.equal(page.focused, page.panel(3).heading);
    page.goBack();
    assert.equal(page.open(), 4);
  },
  "a step opens even if the address cannot change"() {
    const page = openPage({ historyFails: true });
    page.click(page.step(9));
    assert.equal(page.open(), 9);
    page.press("Next step");
    assert.equal(page.open(), 10);
    assert.equal(page.failed, 2);
  },
  "a click that asks for a new tab is left to the browser"() {
    const page = openPage();
    assert.equal(page.click(page.step(8), { metaKey: true }).prevented, false);
    assert.equal(page.open(), 4);
  },
  "the start of the text is on the screen, wherever the step was"() {
    for (const wide of [false, true]) {
      for (let from = 1; from <= 10; from++) {
        for (let to = 1; to <= 10; to++) {
          for (const place of [80, 350, Screen - Row]) {
            const page = openPage({ wide });
            page.click(page.step(from));
            page.scroll += page.step(to).place().top - place;
            page.click(page.step(to));
            assert.equal(page.open(), to);
            assert.ok(page.textTop() >= 64 && page.textTop() <= Screen - 200, `${wide ? "wide" : "narrow"}, ${from} to ${to} at ${place}: ${page.textTop()}`);
          }
        }
      }
    }
  },
  "a step in the middle of a narrow screen stays where it is"() {
    const page = openPage();
    page.scroll = page.step(8).place().top - 300;
    page.click(page.step(8));
    assert.equal(page.step(8).place().top, 300);
  },
};

let failures = 0;
for (const [name, test] of Object.entries(tests)) {
  try {
    test();
  } catch (error) {
    failures++;
    console.error(`FAILED: ${name}\n  ${error.message}`);
  }
}
console.log(failures ? `${failures} of ${Object.keys(tests).length} tests failed` : `${Object.keys(tests).length} tests OK`);
process.exit(failures ? 1 : 0);

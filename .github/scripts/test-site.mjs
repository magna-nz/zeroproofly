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
// What the pretend page takes for granted about the real one.
const numbers = Array.from({ length: 10 }, (_, i) => `step-${i + 1}`);
assert.deepEqual(found.map(panel => panel.id), numbers);
assert.deepEqual([...html.matchAll(/<a class="seq-step [^"]*" href="#([^"]+)">/g)].map(m => m[1]), numbers);
assert.equal(html.split('<div class="seq">').length, 2);
assert.ok(html.indexOf('<script src="site.js"></script>') > html.indexOf('id="step-10"'));
assert.ok(readFileSync(new URL("site.css", docs), "utf8").includes("\n.seq-on .seq-panel:not(.seq-open) { display: none; }\n"));

const Row = 60, Top = 1000; // Pixels. The diagram starts 1000 down the page, and is 600 high.

function openPage({ wide = false, hash = "", historyFails = false, screen = 700, height = 500 } = {}) {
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
    focus() {
      if (!this.names.has("seq-step") && !("tabIndex" in this)) return;
      page.focused = this;
      listeners.focusin?.({ target: this });
    }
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
  steps.forEach((step, i) => step.place = () => at(0, 400, Top + i * Row + (!wide && opened() >= 0 && opened() < i ? height : 0), Row));
  // Beside the steps it is sticky: 72 below the top of the screen, but never past either end of the diagram.
  panels.forEach((panel, i) => panel.place = () => wide
    ? at(430, 800, Math.max(Top, Math.min(page.scroll + 72, Top + Math.max(10 * Row, height) - height)), height)
    : at(0, 400, Top + (i + 1) * Row, height));
  const seq = new Element("seq");
  seq.querySelectorAll = () => steps;
  seq.contains = element => steps.includes(element) || panels.some(p => p.heading === element);
  const buttons = [];
  const listeners = {};
  const location = { get hash() { return page.entries.at(-1); } };
  const change = push => (_, __, address) => {
    if (historyFails) { page.failed++; throw new Error("SecurityError"); }
    if (push) page.entries.push(address); else page.entries[page.entries.length - 1] = address;
  };
  const window = {
    location, innerHeight: screen, history: { replaceState: change(false), pushState: change(true) },
    scrollBy: (_, y) => { page.scroll += y; }, addEventListener: (name, listener) => { listeners[name] = listener; },
    matchMedia: () => ({ matches: true }),
  };
  const document = {
    querySelector: selector => selector === ".seq" ? seq : null, querySelectorAll: () => [],
    addEventListener: (name, listener) => { listeners[name] = listener; },
    getElementById: id => panels.find(p => p.id === id),
    get activeElement() { return page.focused; },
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
    // Chrome clears the focus after popstate, and Safari before it.
    goBack: ({ safari = false } = {}) => {
      page.entries.pop();
      if (safari) page.focused = null;
      listeners.popstate?.();
      page.focused = null;
      listeners.hashchange();
    },
    focusOutside: () => Object.assign(new Element(), { tabIndex: 0 }).focus(),
    // Exactly one step is open, and everything that says so agrees.
    open() {
      const which = list => list.flatMap((yes, i) => yes ? [i + 1] : []);
      const [n, ...more] = which(panels.map(p => p.names.has("seq-open")));
      assert.deepEqual(more, []);
      assert.deepEqual(which(steps.map(s => s.names.has("seq-open"))), [n]);
      assert.deepEqual(which(steps.map(s => s.attributes["aria-expanded"] === "true")), [n]);
      assert.deepEqual(steps.map(s => s.attributes["aria-controls"]), panels.map(p => p.id));
      return n;
    },
    link: (from, to) => panels[from - 1].links.find(link => link.hash === `#step-${to}`),
    // The start of the text is below the top bar, and at least 200 pixels of it are on the screen.
    requireText(where) {
      const { top } = panels[opened()].place();
      assert.ok(top >= 64 && top <= screen - 200, `${where}: the text starts at ${top} of ${screen}`);
    },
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
      page.requireText(wide ? "wide" : "narrow");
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
  "the address names the step that was clicked"() {
    const page = openPage();
    page.click(page.step(8));
    page.click(page.step(2));
    assert.deepEqual([page.open(), page.entries], [2, ["#step-2"]]);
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
    for (const safari of [false, true]) {
      const page = openPage();
      page.click(page.link(4, 3));
      assert.deepEqual([page.open(), page.entries], [3, ["#step-4", "#step-3"]]);
      page.goBack({ safari });
      assert.equal(page.open(), 4);
      page.click(page.step(8));
      page.click(page.link(8, 7));
      assert.deepEqual([page.open(), page.entries], [7, ["#step-8", "#step-7"]]);
      assert.equal(page.focused, page.panel(7).heading);
      page.goBack({ safari });
      assert.equal(page.open(), 8);
      assert.equal(page.focused, page.panel(8).heading); // Not in the text that closed.
    }
  },
  "the focus stays where it is if it was not in the diagram"() {
    const page = openPage({ hash: "#step-2" });
    page.entries.push("#step-3", "");
    page.goBack();
    assert.deepEqual([page.open(), page.focused], [3, null]);
    // Nor if it was there once.
    page.click(page.step(4));
    page.click(page.link(4, 3));
    page.focusOutside();
    page.goBack();
    assert.deepEqual([page.open(), page.focused], [4, null]);
  },
  "going back to a step that is still open does not move the page"() {
    const page = openPage();
    page.click(page.step(8));
    page.entries.push("#checking");
    page.scroll = 5000;
    page.goBack();
    assert.deepEqual([page.open(), page.scroll], [8, 5000]);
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
    for (const wide of [false, true]) for (const screen of [500, 700, 1000]) for (const height of [400, 800]) {
      for (let from = 1; from <= 10; from++) for (let to = 1; to <= 10; to++) for (const place of [80, screen / 2, screen - Row]) {
        const page = openPage({ wide, screen, height });
        const where = `${wide ? "wide" : "narrow"}, text of ${height}, ${from} to ${to} at ${place}`;
        page.click(page.step(from));
        page.scroll += page.step(to).place().top - place;
        page.click(page.step(to));
        assert.equal(page.open(), to);
        page.requireText(where);
        // From the end of the text, where the buttons are.
        page.scroll += page.panel(to).place().bottom - screen;
        if (to < 10) { page.press("Next step"); page.requireText(`${where}, then Next`); }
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

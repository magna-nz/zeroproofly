// Asks the browser for a proof when a form with data-zeroproofly is sent. If the browser cannot do that, the form is sent as usual.
// data-zeroproofly can hold the address of the check. Otherwise it is where the form goes.
(() => {
  "use strict";
  const loaded = Symbol.for("zeroproofly.check");
  if (document[loaded]) return; // A layout and a page may both have the script.
  document[loaded] = true;

  const protocols = ["org-iso-mdoc", "openid4vp-v1-signed"];
  const startTime = 4000; // Browsers open a wallet only for about 5 seconds after a press.
  const answerTime = 120000; // Longer than the verifier takes at most.
  const leaveTime = 10000; // For the verifier to reply to a form. Until then the page is still there.
  let busy = false; // One at a time, because the verifier keeps only the newest request of each visitor.
  let giveUp = null; // Stops waiting for a wallet. False if it was only just asked.
  let finishing = 0; // Until when no press counts, because the last step of a check is on its way.
  let linking = 0; // Until when forms are sent as usual, because a wallet asked now would spoil the link that is on its way.
  const refused = new WeakSet(); // Forms whose wallet gave nothing. After that they are sent as usual.

  const isAllowed = protocol => typeof DigitalCredential.userAgentAllowsProtocol !== "function" || DigitalCredential.userAgentAllowsProtocol(protocol);
  const isSupported = () => typeof DigitalCredential === "function" && typeof navigator.credentials?.get === "function" && protocols.some(isAllowed);

  const post = (url, body, time) => fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body, signal: AbortSignal.timeout(time) });

  const sendAsUsual = async (form, button) => {
    await new Promise(done => setTimeout(done)); // A form cannot be sent from its own submit event, if that is not over yet.
    linking = Date.now() + leaveTime;
    const stop = event => event.stopImmediatePropagation(); // The page's scripts have seen this press already.
    window.addEventListener("submit", stop, true);
    try {
      HTMLFormElement.prototype.requestSubmit.call(form, button?.form === form ? button : null); // Not submit(), which forgets what the pressed button says.
    } finally {
      window.removeEventListener("submit", stop, true);
    }
  };

  const askWallet = digital => new Promise((resolve, reject) => {
    const controller = new AbortController();
    const asked = Date.now();
    giveUp = () => {
      if (Date.now() - asked < 2000) return false; // A double press.
      controller.abort();
      reject(new Error("Pressed again."));
      return true;
    };
    navigator.credentials.get({ mediation: "required", digital, signal: controller.signal }).then(resolve, reject);
  }).finally(() => { giveUp = null; });

  const finish = (check, code) => {
    const form = document.createElement("form");
    form.method = "post";
    form.action = `${check}/finish`;
    form.hidden = true;
    const field = document.createElement("input");
    field.type = "hidden";
    field.name = "code";
    field.value = code;
    form.append(field);
    document.body.append(form);
    form.submit();
  };

  const prove = async (form, button, check) => {
    let digital;
    try {
      const started = await post(`${check}/browser`, "{}", startTime);
      if (!started.ok) throw new Error(`The check answered ${started.status}.`);
      digital = await started.json();
      digital.requests = digital.requests.filter(r => isAllowed(r.protocol)); // Some browsers may refuse them all because of one that they do not know.
      if (digital.requests.length === 0) throw new Error("The browser knows none of these.");
      if (navigator.userActivation?.isActive === false) throw new Error("Too late to open a wallet.");
    } catch {
      await sendAsUsual(form, button); // Before any wallet was asked, so do not make the visitor press twice.
      return;
    }

    let answer;
    try {
      const { protocol, data } = await askWallet(digital);
      answer = JSON.stringify({ protocol, data: typeof data === "string" ? JSON.parse(data) : data });
    } catch {
      // No wallet, or the visitor said no. Browsers do not say which, so the page stays as it is.
      refused.add(form);
      for (const help of form.querySelectorAll("[data-zeroproofly-retry]")) help.hidden = false;
      return;
    }

    let code = ""; // Counts as not answered.
    try {
      const reply = await post(`${check}/browser/answer`, answer, answerTime);
      if (reply.ok) code = (await reply.json()).response_code;
    } catch {
      // Then the verifier says that it did not work.
    }
    finishing = Date.now() + leaveTime;
    finish(check, code);
  };

  // On the window, so that the page's own scripts can stop the form first.
  window.addEventListener("submit", event => {
    const form = event.target;
    if (event.defaultPrevented || !form.hasAttribute("data-zeroproofly") || !isSupported()) return;
    const action = event.submitter?.getAttribute("formaction") ?? form.getAttribute("action");
    const address = new URL(form.getAttribute("data-zeroproofly") || action || document.URL, document.baseURI);
    if (address.origin !== location.origin) return;
    if (busy) {
      // The browser's own window covers the page while it asks, so a later press means that it is gone. Then the form is sent as usual.
      if (!giveUp?.()) event.preventDefault();
      return;
    }
    if (Date.now() < finishing) {
      event.preventDefault();
      return;
    }
    if (Date.now() < linking || refused.has(form)) return;
    event.preventDefault();
    busy = true;
    prove(form, event.submitter, address.origin + address.pathname.replace(/\/+$/, "")).finally(() => { busy = false; });
  });

  window.addEventListener("pageshow", event => {
    if (event.persisted) finishing = linking = 0; // The visitor came back to the page as it was.
  });
})();

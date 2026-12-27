// Asks the browser for a proof when a form with data-zeroproofly is sent. If the browser cannot do that, the form is sent as usual.
// data-zeroproofly can hold the address of the check. Otherwise it is where the form goes.
(() => {
  "use strict";
  const protocols = ["org-iso-mdoc", "openid4vp-v1-signed"];
  const busy = new WeakSet(); // Forms that wait for a wallet.
  const refused = new WeakSet(); // Forms whose last try gave nothing. The next one is sent as usual.

  const isAllowed = protocol => typeof DigitalCredential.userAgentAllowsProtocol !== "function" || DigitalCredential.userAgentAllowsProtocol(protocol);
  const isSupported = () => typeof DigitalCredential === "function" && typeof navigator.credentials?.get === "function" && protocols.some(isAllowed);

  const post = (url, body) => fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body });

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

  const prove = async (form, check) => {
    let digital;
    try {
      const started = await post(`${check}/browser`, "{}");
      if (!started.ok) throw new Error(`The check answered ${started.status}.`);
      digital = await started.json();
      digital.requests = digital.requests.filter(r => isAllowed(r.protocol)); // Some browsers may refuse them all because of one that they do not know.
      if (digital.requests.length === 0) throw new Error("The browser knows none of these.");
    } catch {
      HTMLFormElement.prototype.submit.call(form); // Before any wallet was asked, so do not make the visitor press twice.
      return;
    }

    let answer;
    try {
      const { protocol, data } = await navigator.credentials.get({ mediation: "required", digital });
      answer = JSON.stringify({ protocol, data: typeof data === "string" ? JSON.parse(data) : data });
    } catch {
      // No wallet, or the visitor said no. Browsers do not say which, so the page stays as it is.
      refused.add(form);
      for (const help of form.querySelectorAll("[data-zeroproofly-retry]")) help.hidden = false;
      return;
    }

    let code = ""; // Counts as not answered.
    try {
      const reply = await post(`${check}/browser/answer`, answer);
      if (reply.ok) code = (await reply.json()).response_code;
    } catch {
      // Then the site says that it did not work.
    }
    finish(check, code);
  };

  document.addEventListener("submit", event => {
    const form = event.target;
    if (event.defaultPrevented || !form.hasAttribute("data-zeroproofly") || refused.has(form) || !isSupported()) return;
    const address = new URL(form.getAttribute("data-zeroproofly") || form.getAttribute("action") || "", document.baseURI);
    if (address.origin !== location.origin) return;
    event.preventDefault();
    if (busy.has(form)) return;
    busy.add(form);
    prove(form, address.origin + address.pathname.replace(/\/+$/, "")).finally(() => busy.delete(form));
  });
})();

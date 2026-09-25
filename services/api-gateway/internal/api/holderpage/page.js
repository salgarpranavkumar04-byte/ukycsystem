// The development holder page. It speaks only to the platform's own API, on
// the platform's own origin: the cookie is SameSite=Strict, and every change
// carries the session's anti-CSRF token (§23.4, B5).
"use strict";

const api = "/api/v1/holder/sessions";
let view = null; // the last HolderTransferView, which holds the csrf token
// The challenge is shown once. The page keeps it only until the capture that
// answers it, and never stores it.
let challenge = null;

const el = (id) => document.getElementById(id);
const show = (id, on) => { el(id).hidden = !on; };
const say = (text) => { el("message").textContent = text; };

async function call(path, options = {}) {
  const headers = { "Accept": "application/json" };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    headers["Idempotency-Key"] = crypto.randomUUID();
    if (view) headers["X-UKYC-Holder-CSRF"] = view.csrf_token;
  }
  const response = await fetch(path, {
    method: options.body === undefined ? "GET" : "POST",
    credentials: "same-origin",
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    // The API's error shape: a message a person can read, and a code.
    throw new Error(body.message || response.statusText);
  }
  return body;
}

function render(next) {
  view = next;
  const fields = el("transfer-fields");
  fields.replaceChildren();
  const add = (name, value) => {
    const dt = document.createElement("dt");
    dt.textContent = name;
    const dd = document.createElement("dd");
    dd.textContent = value;
    fields.append(dt, dd);
  };
  add("Who is asking", view.recipient_name);
  add("What for", view.purpose_code);
  add("What they asked for", view.link_only ? "only that the check was passed" : view.requested_claims.join(", "));
  add("Where this has got to", view.state + (view.reason_code ? " (" + view.reason_code + ")" : ""));
  show("open", false);
  show("transfer", true);
  show("select", view.scope === "ENGAGED" && view.state === "REQUESTED");
  show("verify", view.state === "CONSENT_CAPTURED" || view.state === "HOLDER_VERIFICATION_PENDING");
  show("challenge", challenge !== null);
  show("granted", view.scope === "VERIFIED_HOLDER" &&
    (view.state === "HOLDER_VERIFIED" || view.state === "PRE_DISCLOSURE_ACCEPTED"));
  show("used", view.scope === "VERIFIED_HOLDER" &&
    (view.state === "AUTHORIZED" || view.state === "DELIVERY_PENDING" || view.state === "DELIVERED"));
  el("cancel-button").hidden = view.state.startsWith("TRANSFER_") || view.state === "MATERIALIZED";
  if (view.state === "CREDENTIAL_VALIDATED") {
    loadConsent();
  } else {
    show("consent", false);
  }
}

async function loadConsent() {
  const consent = await call(api + "/current/consent");
  el("consent-text").textContent = consent.text;
  el("consent-text").dataset.digest = consent.rendered_text_digest;
  show("consent", consent.state === "REQUESTED");
}

// A click runs its step, shows whatever the platform says went wrong, and
// re-reads the transfer so the page never shows a state the platform left.
function on(id, step) {
  el(id).addEventListener("click", async () => {
    say("");
    try {
      render(await step());
    } catch (err) {
      say(err.message);
      try {
        render(await call(api + "/current"));
      } catch { /* the session is gone; the message stands */ }
    }
  });
}

on("open-button", () => call(api, { body: { request_code: el("request-code").value.trim() } }));
on("select-button", () => call(api + "/current/credential-selection", { body: { share_code: el("share-code").value.trim() } }));
on("capture-button", () => call(api + "/current/consent", {
  body: { decision: "CAPTURE", rendered_text_digest: el("consent-text").dataset.digest },
}));
on("deny-button", () => call(api + "/current/consent", { body: { decision: "DENY" } }));
on("revoke-button", () => call(api + "/current/consent:revoke", { body: {} }));
on("withdraw-button", () => call(api + "/current/consent:withdraw", { body: {} }));
on("cancel-button", () => call(api + "/current/cancel", { body: {} }));

el("challenge-button").addEventListener("click", async () => {
  say("");
  try {
    challenge = await call(api + "/current/challenges", { body: {} });
    el("visual-code").textContent = challenge.visual_code;
    el("active-sequence").textContent = challenge.active_sequence.join(", ");
    render(await call(api + "/current"));
  } catch (err) {
    say(err.message);
  }
});

async function digestOf(text) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

on("capture-button", async () => {
  if (!challenge) throw new Error("Ask for a challenge first.");
  const ref = el("capture-ref").value.trim();
  const body = {
    challenge_id: challenge.challenge_id,
    server_nonce: challenge.server_nonce,
    visual_code: challenge.visual_code,
    capture_ref: ref,
    capture_digest: await digestOf(ref + ":" + challenge.challenge_id),
    duration_ms: 5000,
  };
  challenge = null;
  show("challenge", false);
  return call(api + "/current/captures", { body });
});

// A holder who reloads the page keeps their session.
call(api + "/current").then(render).catch(() => {});

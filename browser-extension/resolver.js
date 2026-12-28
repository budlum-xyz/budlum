// Copyright budlum-xyz (https://github.com/budlum-xyz)
// Licensed under PolyForm Shield License 1.0.0.
//
// Gateway-free BNS cryptographic resolver for Manifest V3.
// Follows the chain's finality from the trust in extension storage to the
// checkpoint a node proves names at (`light_client.js`), fetches
// `bud_bnsGetProof` at that checkpoint from the configured RPC endpoints and
// verifies the Merkle inclusion or absence proof locally using
// `budlum-wallet-core` WASM (`BrowserHeaderFollower`, `BrowserHeaderBook`,
// `resolve_bns`, `verify_bns_proof`). For a site it
// then verifies the name's app bundle (`bud_bnsGetAppBundle`,
// `verify_app_bundle`) and compares its digest with the `x-bud-app-bundle`
// header the gateway answered with.
//
// Security invariant: unverified RPC responses are NEVER rendered, and
// decryption keys for Sealed B.U.D. objects NEVER leave the browser.

import { confusableRefusal, parseBnsHost } from "./bns_host.js";
import { followChain, rpcCall } from "./light_client.js";
import { formatPaymentPrompt, parsePaymentRequestUri } from "./payment_uri.js";

const statusEl = document.getElementById("status");
const detailEl = document.getElementById("detail");
const summaryEl = document.getElementById("proof-summary");

function showError(headline, detail) {
  statusEl.textContent = headline;
  statusEl.className = "status err";
  detailEl.textContent = detail;
}

function showVerified(name, record) {
  statusEl.textContent = "Cryptographically verified: " + name;
  statusEl.className = "status ok";
  detailEl.textContent = record.held
    ? "Inclusion proof verified locally against the registry root of a certified checkpoint."
    : "Absence proof verified locally: name is not registered at this height.";
  summaryEl.hidden = false;
  summaryEl.textContent = JSON.stringify(record, null, 2);
}

async function fetchBnsProof(endpoint, name, height) {
  return JSON.stringify(await rpcCall(endpoint, "bud_bnsGetProof", [name, height]));
}

// The app bundle of `name` and the name's proof, both at the checkpoint this
// page verified.
async function fetchBundleAndProof(endpoint, name, height) {
  const bundle = await rpcCall(endpoint, "bud_bnsGetAppBundle", [name, height]);
  const proof = await rpcCall(endpoint, "bud_bnsGetProof", [name, height]);
  return { bundleJson: JSON.stringify(bundle), proofJson: JSON.stringify(proof) };
}

// Verify the site's app bundle against the trusted headers and compare its
// digest with what the gateway says it served. Returns a line for the page.
async function verifySiteBundle(wasm, book, endpoints, name, height, siteUrl) {
  let verified = null;
  const refusals = [];
  for (const ep of endpoints) {
    try {
      const { bundleJson, proofJson } = await fetchBundleAndProof(ep, name, height);
      verified = JSON.parse(wasm.verify_app_bundle(name, bundleJson, proofJson, book));
      break;
    } catch (err) {
      refusals.push(err.message);
    }
  }
  if (!verified) {
    return { ok: false, line: "App bundle not verified: " + refusals.join("; ") };
  }
  let served = null;
  try {
    const head = await fetch(siteUrl, { method: "HEAD", credentials: "omit", redirect: "error" });
    served = head.headers.get("x-bud-app-bundle");
  } catch (err) {
    return { ok: false, line: "App bundle " + verified.digest + " verified; the gateway could not be read: " + err.message };
  }
  if (served !== verified.digest) {
    return {
      ok: false,
      line: "The gateway names app bundle " + (served || "(none)") + ", the chain binds " + verified.digest
    };
  }
  return { ok: true, line: "App bundle " + verified.digest + " verified; the gateway says it serves the same one", bundle: verified };
}

async function loadWalletCoreWasm() {
  const mod = await import("./wasm/budlum_wallet_core.js");
  if (typeof mod.default === "function") {
    await mod.default();
  }
  if (
    typeof mod.BrowserHeaderBook !== "function" ||
    typeof mod.BrowserHeaderFollower !== "function" ||
    typeof mod.resolve_bns !== "function" ||
    typeof mod.verify_app_bundle !== "function"
  ) {
    throw new Error("budlum_wallet_core WASM bundle is missing BrowserHeaderBook, BrowserHeaderFollower, resolve_bns or verify_app_bundle");
  }
  return mod;
}

// The resolver is web accessible (the redirect rules land on it), so any
// .bud page can load it in a frame and dress its own content around an
// extension-origin "verified" line. It answers only as the top document.
function isFramed() {
  try {
    return window.top !== window.self;
  } catch {
    return true;
  }
}

async function run() {
  if (isFramed()) {
    showError(
      "Refused: the resolver does not answer inside a frame",
      "Open the .bud address in its own tab; a page that frames this verifier could present its own content as verified."
    );
    return;
  }
  const params = new URLSearchParams(window.location.search);
  const rawTarget = params.get("target") || "";
  if (!rawTarget) {
    showError("Missing target URL", "Open a .bud, *.budlum.xyz, or budlum:pay/v1 address to verify it locally.");
    return;
  }

  if (rawTarget.startsWith("budlum:pay/")) {
    const parsedPay = parsePaymentRequestUri(rawTarget);
    if (!parsedPay.ok) {
      showError("Fail-closed: invalid payment request URI", parsedPay.reason);
      return;
    }
    const prompt = formatPaymentPrompt(parsedPay.value, "UNITS");
    // Only the URI's syntax is checked here: nothing proves who wrote the
    // request or that the recipient is the one the payer means. It is shown
    // neutral, never in the green of a verified proof.
    statusEl.textContent = "Well-formed payment request (its sender is not verified): " + prompt.headline;
    statusEl.className = "status";
    detailEl.textContent =
      "The budlum:pay/v1 URI is canonical, which says nothing about who sent it. Compare the full recipient below with one you obtained yourself before your wallet signs.";
    prompt.recipient = parsedPay.value.recipient;
    summaryEl.hidden = false;
    summaryEl.textContent = JSON.stringify(prompt, null, 2);
    return;
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(rawTarget);
  } catch {
    showError("Invalid target URL", "Could not parse URL: " + rawTarget);
    return;
  }

  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    showError("Refused URL scheme", "Only http:, https:, or canonical budlum:pay/v1 URIs are permitted.");
    return;
  }

  const hostResult = parseBnsHost(parsedUrl.host);
  if (!hostResult.ok) {
    showError("Refused host", hostResult.reason);
    return;
  }

  const { rpcEndpoints = [], ldfTrust = "", trustedNames = [] } = await chrome.storage.local.get([
    "rpcEndpoints",
    "ldfTrust",
    "trustedNames"
  ]);

  const confusable = confusableRefusal(hostResult.name, hostResult.apex, trustedNames);
  if (confusable) {
    showError(
      "Refused: confusable .bud name",
      `${confusable.candidate} closely resembles ${confusable.similarTo} (${confusable.reason}), so it is not resolved. Type the exact name of the recipient you trust.`
    );
    return;
  }

  if (!Array.isArray(rpcEndpoints) || rpcEndpoints.length === 0) {
    showError("No RPC endpoints configured", "Configure at least one Budlum RPC endpoint in the extension popup.");
    return;
  }

  if (typeof ldfTrust !== "string" || ldfTrust === "") {
    showError(
      "Fail-closed: no light-client trust",
      "The extension does not know which lane sets certify this chain. Paste the trust of the published genesis in the popup before resolving " + hostResult.name + "."
    );
    return;
  }

  let wasm;
  try {
    wasm = await loadWalletCoreWasm();
  } catch (err) {
    showError(
      "Fail-closed: wallet-core WASM bundle not installed",
      "Build crates/wallet-core with wasm-pack into browser-extension/wasm/ (see browser-extension/README.md). Detail: " + err.message
    );
    return;
  }

  // The first endpoint that leads to a certified checkpoint names the height;
  // the names are then proven there by all of them.
  const book = new wasm.BrowserHeaderBook();
  let trust = ldfTrust;
  let height = null;
  const unreached = [];
  for (const ep of rpcEndpoints) {
    try {
      const walked = await followChain(wasm, book, ep, trust);
      trust = walked.trust;
      height = walked.height;
      if (height !== null) {
        break;
      }
      unreached.push(ep + ": " + walked.error);
    } catch (err) {
      unreached.push(ep + ": " + err.message);
    }
  }
  if (trust !== ldfTrust) {
    await chrome.storage.local.set({ ldfTrust: trust });
  }
  if (height === null) {
    showError(
      "Fail-closed: no certified checkpoint reached",
      "No endpoint led from the stored trust to a certified checkpoint: " + unreached.join("; ")
    );
    return;
  }

  const settled = await Promise.allSettled(
    rpcEndpoints.map((ep) => fetchBnsProof(ep, hostResult.name, height))
  );
  const answers = settled
    .filter((r) => r.status === "fulfilled")
    .map((r) => r.value);

  if (answers.length === 0) {
    showError("All RPC endpoints failed", "Could not fetch bud_bnsGetProof for " + hostResult.name + ".");
    return;
  }

  try {
    const verifiedJson = wasm.resolve_bns(hostResult.name, answers, book);
    const verified = JSON.parse(verifiedJson);
    showVerified(hostResult.name, verified);
    if (!verified.held || hostResult.subdomain) {
      return;
    }
    const site = await verifySiteBundle(wasm, book, rpcEndpoints, hostResult.name, height, parsedUrl.origin + "/");
    detailEl.textContent += "\n" + site.line;
    if (!site.ok) {
      statusEl.className = "status err";
    }
  } catch (err) {
    showError(
      "Fail-closed: BNS proof verification rejected",
      "None of the RPC proofs verified against the certified checkpoint " + height + ": " + err.message
    );
  }
}

run().catch((err) => {
  showError("Fail-closed: the resolver stopped", String((err && err.message) || err));
});

// Copyright budlum-xyz (https://github.com/budlum-xyz)
// Licensed under PolyForm Shield License 1.0.0.
//
// Service worker for Budlum BNS Resolver (Manifest V3).
// Maintains the user-configured RPC endpoints and the light-client trust in
// extension storage. Never sends decryption keys to any remote endpoint.

import { targetRules } from "./host_rules.js";

const DEFAULT_SETTINGS = Object.freeze({
  rpcEndpoints: [
    "http://127.0.0.1:8545"
  ],
  ldfTrust: ""
});

// Put the rules that carry the visited address over the static ones. Until they
// are in place (or if they are refused) the static rules still send every name
// to the resolver, which refuses without a target: nothing loads unverified.
async function installTargetRules() {
  const stored = await (await fetch(chrome.runtime.getURL("rules.json"))).json();
  const held = await chrome.declarativeNetRequest.getDynamicRules();
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: held.map((rule) => rule.id),
    addRules: targetRules(stored, chrome.runtime.getURL("resolver.html"))
  });
}

chrome.runtime.onStartup.addListener(installTargetRules);

chrome.runtime.onInstalled.addListener(async () => {
  await installTargetRules();
  const current = await chrome.storage.local.get(["rpcEndpoints", "ldfTrust"]);
  if (!Array.isArray(current.rpcEndpoints) || current.rpcEndpoints.length === 0) {
    await chrome.storage.local.set({ rpcEndpoints: DEFAULT_SETTINGS.rpcEndpoints });
  }
  if (typeof current.ldfTrust !== "string") {
    await chrome.storage.local.set({ ldfTrust: DEFAULT_SETTINGS.ldfTrust });
  }
  // Header roots pinned by hand are of no use to this version.
  await chrome.storage.local.remove("trustedHeaders");
});

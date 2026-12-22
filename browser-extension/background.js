// Copyright budlum-xyz (https://github.com/budlum-xyz)
// Licensed under PolyForm Shield License 1.0.0.
//
// Service worker for Budlum BNS Resolver (Manifest V3).
// Maintains the user-configured RPC endpoints and the light-client trust in
// extension storage. Never sends decryption keys to any remote endpoint.

const DEFAULT_SETTINGS = Object.freeze({
  rpcEndpoints: [
    "http://127.0.0.1:8545"
  ],
  ldfTrust: ""
});

chrome.runtime.onInstalled.addListener(async () => {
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

// Copyright budlum-xyz (https://github.com/budlum-xyz)
// Licensed under PolyForm Shield License 1.0.0.

import { trustRefusal } from "./light_client.js";

const rpcsEl = document.getElementById("rpcs");
const trustEl = document.getElementById("trust");
const namesEl = document.getElementById("names");
const saveBtn = document.getElementById("save");
const savedEl = document.getElementById("saved");

async function load() {
  const data = await chrome.storage.local.get(["rpcEndpoints", "ldfTrust", "trustedNames"]);
  rpcsEl.value = (data.rpcEndpoints || []).join("\n");
  namesEl.value = (data.trustedNames || []).join("\n");
  trustEl.value = data.ldfTrust || "";
}

// Endpoints are fetched with POST; only http(s) URLs are kept.
function checkEndpoints(endpoints) {
  for (const ep of endpoints) {
    let url;
    try {
      url = new URL(ep);
    } catch {
      return `${ep} is not a URL`;
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return `${ep} is not an http(s) URL`;
    }
  }
  return null;
}

saveBtn.addEventListener("click", async () => {
  const rpcEndpoints = rpcsEl.value
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  const endpointError = checkEndpoints(rpcEndpoints);
  if (endpointError) {
    savedEl.textContent = "Not saved: " + endpointError;
    return;
  }

  const ldfTrust = trustEl.value.trim();
  const trustError = ldfTrust === "" ? null : trustRefusal(ldfTrust);
  if (trustError) {
    savedEl.textContent = "Not saved: " + trustError;
    return;
  }

  const trustedNames = namesEl.value
    .split(/\r?\n/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  await chrome.storage.local.set({ rpcEndpoints, ldfTrust, trustedNames });
  savedEl.textContent = "Saved";
});

load();

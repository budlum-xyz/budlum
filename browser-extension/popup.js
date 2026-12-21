// Copyright budlum-xyz (https://github.com/budlum-xyz)
// Licensed under PolyForm Shield License 1.0.0.

const rpcsEl = document.getElementById("rpcs");
const headersEl = document.getElementById("headers");
const namesEl = document.getElementById("names");
const saveBtn = document.getElementById("save");
const savedEl = document.getElementById("saved");

async function load() {
  const data = await chrome.storage.local.get(["rpcEndpoints", "trustedHeaders", "trustedNames"]);
  rpcsEl.value = (data.rpcEndpoints || []).join("\n");
  namesEl.value = (data.trustedNames || []).join("\n");
  headersEl.value = JSON.stringify(data.trustedHeaders || [], null, 2);
}

const ROOT_HEX = /^(0x)?[0-9a-fA-F]{64}$/;

function isWholeNumber(value) {
  return (
    (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) ||
    (typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value))
  );
}

// A trusted header is the root every proof is checked against: one that is
// malformed is refused here, not discovered by the resolver later.
function checkHeaders(headers) {
  if (!Array.isArray(headers)) {
    return "trusted headers must be a JSON array";
  }
  for (const [i, h] of headers.entries()) {
    if (!h || typeof h !== "object") {
      return `header ${i + 1} is not an object`;
    }
    if (!isWholeNumber(h.height) || !isWholeNumber(h.epoch)) {
      return `header ${i + 1} needs a whole-number height and epoch`;
    }
    if (typeof h.bns_root !== "string" || !ROOT_HEX.test(h.bns_root)) {
      return `header ${i + 1} needs a bns_root of 64 hex characters`;
    }
  }
  return null;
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

  let trustedHeaders;
  try {
    trustedHeaders = JSON.parse(headersEl.value || "[]");
  } catch (err) {
    savedEl.textContent = "Invalid JSON: " + err.message;
    return;
  }
  const headerError = checkHeaders(trustedHeaders);
  if (headerError) {
    savedEl.textContent = "Not saved: " + headerError;
    return;
  }

  const trustedNames = namesEl.value
    .split(/\r?\n/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  await chrome.storage.local.set({ rpcEndpoints, trustedHeaders, trustedNames });
  savedEl.textContent = "Saved";
});

load();

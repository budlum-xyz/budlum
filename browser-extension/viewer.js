// Copyright budlum-xyz (https://github.com/budlum-xyz)
// Licensed under PolyForm Shield License 1.0.0.
//
// Reads a B.U.D. object in this browser: the endpoint carries symbols, and
// `crates/bud-client` checks and opens them here. The key of a sealed object
// stands in the address's fragment, which no request carries.

import { parseObjectView } from "./object_view.js";

const element = (id) => document.getElementById(id);

async function view() {
  const asked = parseObjectView(window.location.search, window.location.hash);
  if (!asked.ok) throw new Error(asked.error);
  // The key does not stay in the address bar or the history.
  if (asked.key) history.replaceState(null, "", window.location.pathname + window.location.search);
  element("object").textContent = asked.object;
  const { rpcEndpoints } = await chrome.storage.local.get(["rpcEndpoints"]);
  if (!Array.isArray(rpcEndpoints) || rpcEndpoints.length === 0) {
    throw new Error("no RPC endpoint is set");
  }
  const { openBud, openMachine } = await import("./bud-client/js/index.js").catch(() => {
    throw new Error("build the client first: see browser-extension/README.md");
  });
  // A QR video is played here as well.
  const machine = openMachine();
  let last;
  for (const gateway of rpcEndpoints) {
    try {
      const bud = openBud({ gateway, machine, register: () => Promise.reject(new Error("read only")) });
      const stream = bud.get(asked.object, {
        key: asked.key,
        onProgress: ({ done, total }) => {
          element("progress").value = total ? done / total : 0;
        },
      });
      // A blob keeps no type: the browser saves the bytes and runs nothing.
      return await new Response(stream).blob();
    } catch (e) {
      last = e;
    }
  }
  throw last;
}

view().then((blob) => {
  element("progress").value = 1;
  element("status").textContent = `Checked against the chain's commitment: ${blob.size} bytes.`;
  const save = element("save");
  save.href = URL.createObjectURL(new Blob([blob], { type: "application/octet-stream" }));
  save.download = element("object").textContent.slice(0, 16);
  save.hidden = false;
}, (e) => {
  element("status").textContent = e.message;
  element("status").className = "err";
});

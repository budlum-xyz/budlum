// The page of a link: `/c/<tag>#<key>`. The browser keeps what stands behind
// `#`; this page fetches the sealed volume by its tag, opens it here and
// offers the file for saving. Nothing of the file is shown as a page of this
// host: it is saved, whatever it says it is.
import init, { openLink, linkFile } from "./bud_client.js";
import { openMachine } from "./machine.js";

const status = document.getElementById("status");
const form = document.getElementById("ask");
const save = document.getElementById("save");
const say = (text) => { status.textContent = text; };

const address = location.href;
// The key leaves the address bar, so that a picture of the screen or a
// shared history does not carry it.
history.replaceState(null, "", location.pathname);

async function sealed() {
  const answer = await fetch(`${location.pathname}/volume`);
  if (answer.status === 404) throw new Error("the link has been taken back or has ended");
  if (!answer.ok) throw new Error(`the gateway answered ${answer.status}`);
  return new Uint8Array(await answer.arrayBuffer());
}

async function open(volume, passphrase) {
  const inside = openLink(address, volume, passphrase, Math.floor(Date.now() / 1000));
  let items = inside.bytes;
  if (inside.film) {
    const machine = openMachine({ url: "/machine/bud_web.wasm" });
    items = await machine.play(items, []);
    machine.close();
  }
  const file = linkFile(items);
  save.href = URL.createObjectURL(new Blob([file.content], { type: "application/octet-stream" }));
  save.download = file.name.replace(/[\/\\\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "_") || "file";
  save.textContent = `Save ${save.download}`;
  save.hidden = false;
  form.hidden = true;
  say(`${file.content.length} bytes, opened on this device`);
}

async function start() {
  await init("/machine/bud_client_bg.wasm");
  const volume = await sealed();
  if (/#[0-9a-f]{64}p/.test(address)) {
    form.hidden = false;
    say("this link asks for a passphrase");
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const passphrase = document.getElementById("passphrase").value;
      say("opening");
      setTimeout(() => open(volume, passphrase).catch((e) => say(String(e?.message ?? e))), 0);
    });
    return;
  }
  await open(volume, "");
}

start().catch((e) => say(String(e?.message ?? e)));

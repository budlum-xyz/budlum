// The gateway's pages in a real browser, under the policy the gateway sends:
//
//   node browser.mjs <pkg directory> <answers of examples/node_answers.rs> [browser]
//
// It opens a link, one with a passphrase, one that was taken back, and plays
// the QR video of an object; then it speaks and films with the modules of a
// call, from the browser's made-up microphone and camera. Chrome is driven over its own debugging pipe, so
// nothing is installed for it.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

const [pkg, answersFile, browser = process.env.BUD_CHROME ?? "google-chrome"] =
  process.argv.slice(2);
const answers = JSON.parse(fs.readFileSync(answersFile, "utf8"));
const here = (file) => new URL(file, import.meta.url);
const views = fs.readFileSync(here("../../../src/web_gateway/object_views.rs"), "utf8");

// The first string of Rust after `mark`, as the gateway serves it.
function literal(mark) {
  const from = views.indexOf(mark);
  assert.notEqual(from, -1, `the gateway has no ${mark}`);
  const [, text] = /"((?:[^"\\]|\\[^])*)"/.exec(views.slice(from));
  return JSON.parse(`"${text.replace(/\\\n\s*/g, "")}"`);
}

const POLICY = literal("pub const FILM_PAGE_CSP");
const LINK_PAGE = literal("pub const fn link_page");
const FILM_PAGE = literal("pub fn qr_page");
assert.match(LINK_PAGE, /<\/html>/);
assert.match(FILM_PAGE, /<\/html>/);

const JS = "text/javascript; charset=utf-8";
const HTML = "text/html; charset=utf-8";
const gateway = (file) => fs.readFileSync(here(`../../../src/web_gateway/${file}`));
const files = new Map([
  ...["desk.js", "film.js", "machine.js", "machine-worker.js"]
    .map((name) => [`/machine/${name}`, [JS, fs.readFileSync(here(name))]]),
  ["/machine/page.js", [JS, gateway("film_page.js")]],
  ["/machine/link.js", [JS, gateway("link_page.js")]],
  ["/machine/bud_client.js", [JS, fs.readFileSync(path.join(pkg, "bud_client.js"))]],
  ["/machine/bud_client_bg.wasm",
    ["application/wasm", fs.readFileSync(path.join(pkg, "bud_client_bg.wasm"))]],
  ["/machine/bud_web.wasm", ["application/wasm", fs.readFileSync(path.join(pkg, "bud_web.wasm"))]],
]);
for (const { address, volume } of answers.links) {
  const at = address.split("#")[0];
  files.set(at, [HTML, LINK_PAGE]);
  files.set(`${at}/volume`, ["application/octet-stream", Buffer.from(volume, "hex")]);
}
const gone = `/c/${"0".repeat(64)}`;
files.set(gone, [HTML, LINK_PAGE]);
const object = "a1".repeat(32);
const film = Buffer.from(answers.films[0].film, "hex");
const content = pages();
files.set(`/o/${object}/qr`, [HTML, FILM_PAGE]);
files.set(`/o/${object}/film`, ["application/octet-stream", film]);

// The voice and the picture of a call, on a page with no policy of its own.
for (const name of ["voice.js", "camera.js"]) {
  files.set(`/call/${name}`, [JS, fs.readFileSync(here(`../../bud-call/web/${name}`))]);
}
files.set("/call/", [HTML, "<!doctype html><p id=\"status\">ready</p>"]);

// The content of the first video, as `test.mjs` makes it.
function pages() {
  let x = 0x2545f491;
  let out = "";
  for (let line = 0; line < 2000; line++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    out += `${line}: holder ${(x >>> 0) % 97} keeps ${x >>> 20} symbols, edition 0\n`;
  }
  return Buffer.from(out);
}

const asked = [];
const server = http.createServer((request, response) => {
  asked.push(request.url);
  const at = request.url.split("?")[0];
  const [type, body] = files.get(at) ?? ["text/plain", "none"];
  response.writeHead(files.has(at) ? 200 : 404, {
    "content-type": type,
    ...(at.startsWith("/call/") ? {} : { "content-security-policy": POLICY }),
    "x-content-type-options": "nosniff",
    ...(at.endsWith("/film") ? { "x-bud-content-length": content.length } : {}),
  });
  response.end(body);
});
await new Promise((r) => { server.listen(0, "127.0.0.1", r); });
const origin = `http://127.0.0.1:${server.address().port}`;

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "bud-browser-"));
const chrome = spawn(browser, [
  "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
  "--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream",
  "--autoplay-policy=no-user-gesture-required",
  "--no-proxy-server", "--remote-debugging-pipe", `--user-data-dir=${profile}`, "about:blank",
], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
const [, , , toChrome, fromChrome] = chrome.stdio;
const waits = new Map();
const said = [];
let last = 0;
let rest = "";
fromChrome.setEncoding("utf8");
fromChrome.on("data", (some) => {
  const parts = (rest + some).split("\0");
  rest = parts.pop();
  for (const part of parts) {
    const { id, result, error, method, params } = JSON.parse(part);
    if (method === "Log.entryAdded") said.push(params.entry.text);
    if (method === "Runtime.exceptionThrown") said.push(params.exceptionDetails.text);
    if (!waits.has(id)) continue;
    const [done, fail] = waits.get(id);
    waits.delete(id);
    if (error) fail(new Error(error.message));
    else done(result);
  }
});
chrome.on("error", (e) => { throw e; });
const command = (method, params = {}, sessionId = undefined) => new Promise((done, fail) => {
  last += 1;
  waits.set(last, [done, fail]);
  toChrome.write(`${JSON.stringify({ id: last, method, params, sessionId })}\0`);
});

// A page of its own at `address`: `look(js)` answers what `js` is there.
async function visit(address) {
  const { targetId } = await command("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await command("Target.attachToTarget", { targetId, flatten: true });
  const send = (method, params) => command(method, params, sessionId);
  await Promise.all(["Page.enable", "Log.enable", "Runtime.enable"].map((m) => send(m)));
  // What the page offers for saving is kept, for its policy lets nobody read it.
  await send("Page.addScriptToEvaluateOnNewDocument", {
    source: `{ const make = URL.createObjectURL.bind(URL);
      URL.createObjectURL = (blob) => { window.offered = blob; return make(blob); }; }`,
  });
  await send("Page.navigate", { url: origin + address });
  const look = async (expression) => {
    const { result, exceptionDetails } = await send("Runtime.evaluate", {
      expression, awaitPromise: true, returnByValue: true,
    });
    assert.equal(exceptionDetails, undefined, JSON.stringify(exceptionDetails));
    return result.value;
  };
  const status = async (wanted) => {
    let now;
    for (let i = 0; i < 1_200; i++) {
      now = await look(`document.getElementById("status")?.textContent ?? ""`);
      if (wanted.test(now)) return now;
      await new Promise((r) => { setTimeout(r, 100); });
    }
    throw new Error(`the page of ${address} says ${JSON.stringify(now)}; ${said.join("; ")}`);
  };
  const offered = async () => Buffer.from(await look(`(async () => Array.from(
    new Uint8Array(await window.offered.arrayBuffer()), (b) => b.toString(16).padStart(2, "0"))
    .join(""))()`), "hex");
  const close = () => command("Target.closeTarget", { targetId });
  return { look, status, offered, close };
}

const SAVE = `(() => { const a = document.getElementById("save");
  return [a.hidden, a.download, a.textContent]; })()`;
try {
  for (const { address, word } of answers.links) {
    const page = await visit(address);
    if (word) {
      await page.status(/asks for a passphrase/);
      const enter = (text) => page.look(`document.getElementById("passphrase").value =
        ${JSON.stringify(text)}; document.querySelector("#ask button").click()`);
      await enter("another");
      await page.status(/does not open/);
      assert.equal((await page.look(SAVE))[0], true, "nothing is offered");
      await enter(word);
    }
    await page.status(/^11 bytes, opened on this device$/);
    assert.deepEqual(await page.look(SAVE), [false, "letter.txt", "Save letter.txt"]);
    assert.equal((await page.offered()).toString(), "dear friend");
    assert.equal(await page.look("location.hash"), "", "the key left the address bar");
    await page.close();
    const key = address.split("#")[1].slice(0, 64);
    assert.ok(asked.every((url) => !url.includes(key)), "the key never left the browser");
  }
  console.log("the_page_of_a_link_opens_the_file: ok");

  const taken = await visit(`${gone}#${"1".repeat(64)}o0`);
  await taken.status(/taken back or has ended/);
  await taken.close();
  console.log("a_link_that_was_taken_back_says_so: ok");

  const player = await visit(`/o/${object}/qr?fps=60`);
  await player.status(new RegExp(`^${content.length} bytes came back from ${film.length} bytes`));
  assert.ok((await player.offered()).equals(content), "bit for bit, read from the canvas");
  assert.ok(await player.look(`document.getElementById("frames").width > 300`));
  await player.close();
  console.log("the_page_of_a_film_reads_it_back_from_the_screen: ok");

  const call = await visit("/call/");
  await call.status(/ready/);
  const did = await call.look(`(async () => {
    const [voice, camera] = [await import("./voice.js"), await import("./camera.js")];
    const rest = (ms) => new Promise((r) => { setTimeout(r, ms); });
    const both = await navigator.mediaDevices.getUserMedia({ audio: true, video: true });
    const packets = [];
    const speech = await voice.speak(both.getAudioTracks()[0], (bytes) => packets.push(bytes));
    await rest(1500);
    speech.pause();
    await rest(300);
    const before = packets.length;
    await rest(600);
    const paused = packets.length - before;
    speech.resume();
    await rest(600);
    await speech.stop();
    const message = voice.voiceMessage(packets);
    await voice.hear(message);
    const { encodes, decodes } = await camera.canDo();
    const name = camera.choose(encodes, [decodes]);
    const canvas = document.createElement("canvas");
    const show = camera.screen(canvas, name);
    const pictures = [];
    let shots = 0;
    const stop = camera.film(both.getVideoTracks()[0], name, {}, () => {
      shots += 1;
      return shots === 1 ? "key" : shots % 3 === 0 ? "change" : "skip";
    }, (bytes, key, at) => { pictures.push(key); show(bytes, key, at); });
    await rest(2000);
    await stop();
    await rest(500);
    return { packets: packets.length, sizes: [...new Set(packets.map((p) => p.length))], paused,
      message: message.length, name, shots, pictures, size: [canvas.width, canvas.height] };
  })()`);
  assert.ok(did.packets > 20, JSON.stringify(did));
  assert.deepEqual(did.sizes, [240], "every packet of a voice has one length");
  assert.ok(did.paused <= 1 && did.packets > 25, "a pause leaves packets out, then it goes on");
  assert.equal(did.message, 8 + 240 * did.packets);
  assert.ok(did.name, "this browser films");
  assert.equal(did.pictures.filter((key) => key).length, 1, "a key picture when it is asked for");
  assert.ok(did.pictures.length > 3 && did.pictures.length <= did.shots / 3 + 2);
  assert.deepEqual(did.size, [640, 360], "the listener sees the picture");
  await call.close();
  console.log("a_call_speaks_and_films_in_a_browser: ok");

  const blocked = said.filter((text) => !/404|favicon/.test(text));
  assert.deepEqual(blocked, [], "the policy of the pages lets them work");
} finally {
  // Asked to close, Chrome ends its helpers first: killed, it leaves them
  // writing into the profile while the profile is taken away.
  if (chrome.exitCode === null && chrome.signalCode === null) {
    const over = new Promise((r) => { chrome.on("exit", r); });
    const late = setTimeout(() => chrome.kill("SIGKILL"), 10_000);
    toChrome.on("error", () => {});
    command("Browser.close").catch(() => {});
    await over;
    clearTimeout(late);
  }
  server.close();
  fs.rmSync(profile, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
}

// The page of an object's QR video: it plays the video the holders store,
// reads every picture back from the canvas, and rebuilds the content from
// them with the machine the page itself runs. An object that is no QR video
// is drawn as its frame stream (`/qr.js`).
import { LINES, restore, sourcesOf } from "./film.js";
import { openMachine } from "./machine.js";

// Cells of white around a picture, as every QR code has.
const QUIET = 4;
// A picture is drawn this wide or a little wider.
const WIDTH = 640;

const object = location.pathname.split("/")[2] ?? "";
const params = new URLSearchParams(location.search);
const line = LINES.includes(Number(params.get("line"))) ? Number(params.get("line")) : LINES[0];
const fps = Math.min(60, Math.max(1, Number(params.get("fps")) || 10));

const status = document.getElementById("status");
const say = (text) => { status.textContent = text; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const canvas = document.getElementById("frames");
const screen = canvas.getContext("2d", { willReadFrequently: true });
const cell = document.createElement("canvas");
const small = cell.getContext("2d", { willReadFrequently: true });

// Draw a picture and answer what the canvas shows of it.
function show(side, cells) {
  const whole = side + 2 * QUIET;
  const scale = Math.max(1, Math.round(WIDTH / whole));
  if (canvas.width !== whole * scale) canvas.width = canvas.height = whole * scale;
  if (cell.width !== side) cell.width = cell.height = side;
  small.putImageData(new ImageData(new Uint8ClampedArray(cells), side), 0, 0);
  screen.imageSmoothingEnabled = false;
  screen.fillStyle = "#fff";
  screen.fillRect(0, 0, canvas.width, canvas.height);
  screen.drawImage(cell, QUIET * scale, QUIET * scale, side * scale, side * scale);
  // One dot of every cell, from the picture on the screen.
  const seen = screen.getImageData(QUIET * scale, QUIET * scale, side * scale, side * scale).data;
  const out = new Uint8Array(side * side * 4);
  const half = scale >> 1;
  for (let y = 0; y < side; y++) {
    for (let x = 0; x < side; x++) {
      const at = ((y * scale + half) * side * scale + x * scale + half) * 4;
      out.set(seen.subarray(at, at + 4), (y * side + x) * 4);
    }
  }
  return out;
}

async function bytes(path, none) {
  const answer = await fetch(path);
  if (none.includes(answer.status)) return null;
  if (!answer.ok) throw new Error(`${path} answered ${answer.status}`);
  return { body: new Uint8Array(await answer.arrayBuffer()), headers: answer.headers };
}

const store = {
  async film(key) {
    const got = await bytes(`/o/${key}/film`, [404]);
    if (got === null) return null;
    const sources = (got.headers.get("x-bud-sources") ?? "").split(",").filter((s) => s !== "");
    return { film: got.body, sources, len: Number(got.headers.get("x-bud-content-length")) };
  },
  async content(key) {
    return (await bytes(`/o/${key}/content`, [])).body;
  },
};

// Any other object: its fountain frames, drawn by the script beside this one.
function frames() {
  const script = document.createElement("script");
  script.src = "/qr.js";
  document.body.append(script);
}

function offer(content) {
  const link = document.getElementById("save");
  link.href = URL.createObjectURL(new Blob([content]));
  link.download = object.slice(0, 16);
  link.hidden = false;
}

async function play() {
  const held = await store.film(object);
  if (held === null) {
    frames();
    return;
  }
  const machine = openMachine({ url: "/machine/bud_web.wasm" });
  const paced = async (side, cells, { first, count }) => {
    const shown = show(side, cells);
    say(`${Math.min(first + line, count)} of ${count} symbols`);
    await sleep(1000 / fps);
    return shown;
  };
  let count = 0;
  let told = "";
  if (held.len <= machine.limit) {
    const sources = await sourcesOf(machine, store, held.sources);
    const content = await restore(machine, held.film, sources, line, paced);
    offer(content);
    told = `${content.length} bytes came back from ${held.film.length} bytes of film`;
    say(told);
    count = await machine.hold(held.film);
  } else {
    count = await machine.hold(held.film);
    told = "this content is too long for this device: the film plays, and nothing is read back";
  }
  // The film plays on, for whoever watches or records it.
  for (let first = 0; count > line; first = first + line < count ? first + line : 0) {
    const { side, cells } = await machine.picture(line, first);
    show(side, cells);
    say(told);
    await sleep(1000 / fps);
  }
  if (count > 0) {
    const { side, cells } = await machine.picture(line, 0);
    show(side, cells);
  }
}

play().catch((e) => say(String(e?.message ?? e)));

// The wasm module against a chain in memory, run by Node:
//
//   node test.mjs <pkg directory> <answers of examples/node_answers.rs>
//
// It checks that the browser build codes the node's records, reads back what
// it put, and uploads a 1 GiB file with one segment in memory.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { Desk } from "./desk.js";
import { LINES, contentOf, restore, sourcesOf } from "./film.js";
import { Machine } from "./machine.js";

const [pkg, answersFile] = process.argv.slice(2);
const answers = JSON.parse(fs.readFileSync(answersFile, "utf8"));
const wasm = await import(pathToFileURL(path.resolve(pkg, "bud_client.js")));
const instance = await wasm.default({
  module_or_path: fs.readFileSync(path.join(pkg, "bud_client_bg.wasm")),
});

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bud-client-"));
process.on("exit", () => fs.rmSync(dir, { recursive: true, force: true }));

// The bytes `tests/support/mod.rs` makes, `len` of them, to a file.
function noiseFile(len) {
  const name = path.join(dir, `noise-${len}`);
  const fd = fs.openSync(name, "w");
  let x = 0x9e3779b9;
  let left = len;
  while (left > 0) {
    const words = new Uint32Array(Math.min(1 << 18, Math.ceil(left / 4)));
    for (let i = 0; i < words.length; i++) {
      x ^= x << 13;
      x ^= x >>> 17;
      x ^= x << 5;
      words[i] = x >>> 0;
    }
    const n = Math.min(left, words.byteLength);
    fs.writeSync(fd, new Uint8Array(words.buffer, 0, n));
    left -= n;
  }
  fs.closeSync(fd);
  return name;
}

const HOLDER = "11".repeat(32);

// The host of a page, with files for the page's file and scratch, and the
// chain and its one holder behind `callAll`. `keep`: hold the symbols.
class Host {
  constructor({ file, machine = null, keep = true, chain = { records: new Map(), held: new Map(), put: 0 } }) {
    this.chain = chain;
    this.machine = machine;
    this.keep = keep;
    this.source = file ? fs.openSync(file, "r") : null;
    this.scratch = fs.openSync(path.join(dir, "scratch"), "w+");
    this.out = [];
    this.memory = 0;
  }

  async callAll(methods, params) {
    this.memory = Math.max(this.memory, instance.memory.buffer.byteLength);
    return methods.map((method, i) => {
      try {
        return JSON.stringify({ result: this.answer(method, params[i]) });
      } catch (e) {
        return JSON.stringify({ error: { message: String(e.message) } });
      }
    });
  }

  answer(method, text) {
    if (method === "bud_storagePutSymbols" && !this.keep) {
      this.chain.put += 1;
      return { stored: 1, relay_error: null };
    }
    const p = JSON.parse(text);
    switch (method) {
      case "bud_storagePlan":
        return answers.plans[p.class];
      case "bud_storageGetObject": {
        const record = this.chain.records.get(p.object);
        if (!record) return { status: "unknown" };
        const film = {
          name: "", row: 0, cold_bytes: record.object_len, may_be_source: true,
        };
        return { status: "live", record, film, bases: this.chain.bases?.get(p.object) ?? null };
      }
      case "bud_storageGetPlacement": {
        const r = this.chain.records.get(p.object);
        const segment = r.profile.k_max * r.profile.symbol_size;
        const last = p.segment >= Math.ceil(r.object_len / segment) - 1;
        const short = last && r.object_len % segment !== 0;
        return {
          status: "live",
          shares: [{
            validator: HOLDER,
            class: "Full",
            first_esi: 0,
            symbols: short ? r.tail_symbols : r.symbols_per_segment,
          }],
        };
      }
      case "bud_storagePutSymbols":
        assert.ok(p.items.length >= 1 && p.items.length <= 64);
        for (const item of p.items) {
          this.chain.held.set(`${p.object}/${p.segment}/${item.symbol.esi}`, item);
        }
        return { stored: p.items.length, relay_error: null };
      case "bud_storageGetSymbols": {
        const items = [];
        for (let esi = p.first_esi; esi < p.first_esi + p.count; esi++) {
          const item = this.chain.held.get(`${p.object}/${p.segment}/${esi}`);
          if (item) items.push(item);
        }
        return { items, symbols: [] };
      }
      default:
        throw new Error(`no method ${method}`);
    }
  }

  async register(registration) {
    const { object, record, sources } = JSON.parse(registration);
    this.chain.records.set(object, record);
    if (sources) (this.chain.bases ??= new Map()).set(object, sources);
  }

  async wait() {}
  progress() {}

  get sourceLength() {
    return fs.fstatSync(this.source).size;
  }

  readSource(offset, len) {
    return positioned(this.source, offset, len);
  }

  clearScratch() {
    fs.ftruncateSync(this.scratch, 0);
  }

  writeScratch(offset, bytes) {
    assert.equal(fs.writeSync(this.scratch, bytes, 0, bytes.length, offset), bytes.length);
  }

  readScratch(offset, len) {
    return positioned(this.scratch, offset, len);
  }

  get filmLimit() {
    return this.machine ? 64 << 20 : 0;
  }

  writeFilm(content, sources) {
    return this.machine.write(content, sources);
  }

  playFilm(film, sources) {
    return this.machine.play(film, sources);
  }

  traces(content) {
    return this.machine.traces(content);
  }

  output(bytes) {
    this.out.push(bytes);
  }
}

function positioned(fd, offset, len) {
  const bytes = new Uint8Array(len);
  return bytes.subarray(0, fs.readSync(fd, bytes, 0, len, offset));
}

const options = { class: "kale", days: 30 };

for (const { len, record } of answers.records) {
  const file = noiseFile(len);
  const host = new Host({ file, keep: len < 1_000_000 });
  const stored = JSON.parse(await wasm.put(host, JSON.stringify(options)));
  assert.deepEqual(stored.record, record, `the record of ${len} bytes`);
  assert.equal(stored.undelivered, 0);
  if (len < 1_000_000) {
    const reader = new Host({ chain: host.chain });
    assert.equal(await wasm.get(reader, stored.object, undefined), len);
    assert.deepEqual(Buffer.concat(reader.out), fs.readFileSync(file));
  }
}
console.log("a_browser_build_codes_the_same_record_as_the_node: ok");

{
  // Text codes with the pure-Rust encoder; sealed, it opens with its key
  // alone.
  const file = path.join(dir, "text");
  fs.writeFileSync(file, "Budlum stores the shortest complete representation.\n".repeat(20_000));
  const host = new Host({ file });
  const key = "07".repeat(32);
  const stored = JSON.parse(await wasm.put(host, JSON.stringify({ ...options, key })));
  assert.ok(stored.record.object_len < fs.statSync(file).size / 4);
  const reader = new Host({ chain: host.chain });
  await wasm.get(reader, stored.object, key);
  assert.deepEqual(Buffer.concat(reader.out), fs.readFileSync(file));
  await assert.rejects(wasm.get(new Host({ chain: host.chain }), stored.object, undefined));
  await assert.rejects(wasm.get(new Host({ chain: host.chain }), stored.object, "08".repeat(32)));

  const open = JSON.parse(await wasm.put(new Host({ file, chain: host.chain }), JSON.stringify(options)));
  const part = new Host({ chain: host.chain });
  await wasm.readRange(part, open.object, 1_000, 5_000);
  assert.deepEqual(Buffer.concat(part.out), fs.readFileSync(file).subarray(1_000, 5_000));
}
console.log("a page reads back what it sealed: ok");

// The bytes `tests/support/mod.rs` calls `pages(version)`.
function pages(version) {
  let x = 0x2545f491;
  let out = "";
  for (let line = 0; line < 2000; line++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    const edition = line % 500 === 250 ? version : 0;
    out += `${line}: holder ${(x >>> 0) % 97} keeps ${x >>> 20} symbols, edition ${edition}\n`;
  }
  return new TextEncoder().encode(out);
}

const machineModule = await WebAssembly.compile(fs.readFileSync(path.join(pkg, "bud_web.wasm")));
{
  const desk = await Desk.open(machineModule);
  assert.ok(answers.films.length > 0, "run the example with --features machine");
  for (const { version, lean, film } of answers.films) {
    const near = lean === null ? [] : [pages(lean)];
    const made = await desk.write(pages(version), near);
    assert.equal(Buffer.from(made).toString("hex"), film, `the video of version ${version}`);
    assert.deepEqual(Buffer.from(await desk.play(made, near)), Buffer.from(pages(version)));
  }

  // Through the client: put as a video, played back from the symbols.
  const store = async (version, chain, sources) => {
    const file = path.join(dir, `pages-${version}`);
    fs.writeFileSync(file, pages(version));
    const host = new Host({ file, machine: desk, chain });
    const stored = JSON.parse(await wasm.put(host, JSON.stringify({ ...options, sources })));
    const reader = new Host({ machine: desk, chain: host.chain });
    await wasm.get(reader, stored.object, undefined);
    assert.deepEqual(Buffer.concat(reader.out), fs.readFileSync(file));
    return { stored, chain: host.chain };
  };
  const first = await store(0, undefined, []);
  assert.equal(first.stored.record.codec, 29);
  const second = await store(1, first.chain, [first.stored.object]);
  assert.deepEqual(second.stored.sources, [first.stored.object]);
}
console.log("a_browser_object_matches_the_node_object_byte_for_byte: ok");

{
  // What the gateway's page does: the video's pictures are shown, read from
  // the screen, and the content comes back from them. The gateway answers a
  // video with the objects it leans on, and each of those the same way.
  const desk = await Desk.open(machineModule);
  const base = await desk.write(pages(0));
  const next = await desk.write(pages(1), [pages(0)]);
  const third = pages(2).subarray(0, 40_000);
  const last = await desk.write(third, [pages(1)]);
  const held = {
    base: { film: base, sources: [] },
    next: { film: next, sources: ["base"] },
    last: { film: last, sources: ["next"] },
  };
  let asked = 0;
  const store = {
    film: async (key) => { asked++; return held[key] ?? null; },
    content: async (key) => (key === "plain" ? pages(3) : assert.fail(key)),
  };
  const known = new Map();
  assert.deepEqual(await contentOf(desk, store, "plain", known), pages(3));
  const sources = await sourcesOf(desk, store, held.last.sources, known);
  assert.deepEqual(sources, [pages(1)]);
  assert.equal(asked, 3);
  for (const line of LINES) {
    let pictures = 0;
    // A screen that spoils a corner of every picture.
    const screen = (side, cells) => {
      pictures++;
      const shown = cells.slice();
      for (let i = 0; i < 6; i++) shown.fill(0, (20 * side + 40 + i) * 4, (20 * side + 41 + i) * 4);
      return shown;
    };
    const content = await restore(desk, last, sources, line, screen);
    assert.deepEqual(Buffer.from(content), Buffer.from(third), `${line} symbols a picture`);
    assert.equal(pictures, Math.ceil(desk.hold(last) / line));
  }
  // A screen that shows nothing gives nothing.
  await assert.rejects(restore(desk, last, sources, 24, (_, cells) => cells.fill(255)));
}
console.log("the_gateway_page_restores_from_symbols: ok");

{
  // One picture shows 24 QR codes at once: symbol k is the bit 7 - k / 3 of
  // the channel k mod 3, dark where the bit is 0. A film is 24 times shorter
  // and every code is read by its own repair.
  assert.equal(LINES[0], 24);
  const desk = await Desk.open(machineModule);
  const content = fs.readFileSync(noiseFile(150_000));
  const film = await desk.write(content);
  const count = desk.hold(film);
  assert.ok(count > 24, "the content takes more than one picture");
  const alone = [];
  await restore(desk, film, [], 1, (side, cells) => {
    alone.push({ side, cells: cells.slice() });
    return cells;
  });
  assert.equal(alone.length, count);
  const together = [];
  const back = await restore(desk, film, [], 24, (side, cells) => {
    together.push({ side, cells: cells.slice() });
    return cells;
  });
  assert.deepEqual(Buffer.from(back), Buffer.from(content));
  assert.equal(together.length, Math.ceil(count / 24));
  const first = together[0];
  for (let k = 0; k < 24; k++) {
    const one = alone[k];
    assert.equal(one.side, first.side);
    for (let i = 0; i < one.cells.length; i += 4) {
      const bit = (first.cells[i + (k % 3)] >> (7 - Math.floor(k / 3))) & 1;
      assert.equal(bit === 0, one.cells[i] < 128, `code ${k}, cell ${i / 4}`);
    }
  }
}
console.log("a_page_plays_and_reads_twenty_four_at_once: ok");

{
  // Workers that answer, and one that falls at its first work.
  let started = 0;
  let fallen = 0;
  class Fake {
    postMessage(data) {
      queueMicrotask(() => {
        if (data.role) this.onmessage({ data: { ready: true } });
        else if (started <= 3) {
          fallen++;
          this.onerror({ message: "out of memory" });
        } else this.onmessage({ data: { id: data.id, value: data.args[0] } });
      });
    }

    terminate() {
      this.gone = true;
    }
  }
  const made = [];
  const machine = new Machine({
    module: Promise.resolve(machineModule),
    hands: 2,
    start: () => {
      started++;
      made.push(new Fake());
      return made.at(-1);
    },
  });
  await assert.rejects(machine.play(pages(0), []), /out of memory/);
  assert.equal(fallen, 1);
  assert.ok(made.every((w) => w.gone), "its whole crew goes");
  // The next work finds a new crew: two hands and a desk.
  assert.deepEqual(await machine.play(pages(0), []), pages(0));
  assert.equal(started, 6);
}
console.log("a_worker_that_falls_is_replaced: ok");

for (const { address, word, volume } of answers.links) {
  // What the page of a link does, with the module alone and no wallet.
  const sealed = new Uint8Array(Buffer.from(volume, "hex"));
  const whole = `https://bud.example${address}`;
  const inside = wasm.openLink(whole, sealed, word, 1);
  assert.equal(inside.film, false);
  const file = wasm.linkFile(inside.bytes);
  assert.equal(file.name, "letter.txt");
  assert.equal(Buffer.from(file.content).toString(), "dear friend");
  if (word) assert.throws(() => wasm.openLink(whole, sealed, "another", 1), /does not open/);
  assert.throws(() => wasm.openLink(whole.split("#")[0], sealed, word, 1), /key is missing/);
}
assert.equal(answers.links.length, 2);
console.log("a_link_opens_in_a_browser_without_a_wallet: ok");

{
  // Four segments and a 1 GiB file leave the module's memory the same size,
  // up to the page's rounding: what grows with the file is not in it.
  const segment = 4096 * 2911;
  const small = new Host({ file: noiseFile(4 * segment), keep: false });
  await wasm.put(small, JSON.stringify(options));
  const large = new Host({ file: noiseFile(1 << 30), keep: false });
  const stored = JSON.parse(await wasm.put(large, JSON.stringify(options)));
  assert.equal(stored.undelivered, 0);
  assert.ok(large.chain.put > 0);
  const mib = (n) => (n / (1 << 20)).toFixed(0);
  console.log(`memory: ${mib(small.memory)} MiB for 4 segments, ${mib(large.memory)} MiB for 1 GiB`);
  assert.ok(large.memory <= small.memory + segment, "memory grows with the file");
  assert.ok(large.memory < 256 << 20, "more than a segment and its symbols is held");
}
console.log("a_one_gib_file_uploads_from_wasm_with_one_segment_in_memory: ok");

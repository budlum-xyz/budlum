// The worker of `index.js`: one wasm module, one job at a time per worker.
import init, * as wasm from "../pkg/bud_client.js";
import { BudHost, openScratch } from "./host.js";

const ready = init();
// Answers the page owes: a registration, room for more output.
const owed = new Map();
let nextOwed = 1;

function ask(kind, body) {
  return new Promise((resolve, reject) => {
    const id = nextOwed++;
    owed.set(id, { resolve, reject });
    postMessage({ kind, id, ...body });
  });
}

// The page's machine, over messages: the page owns its workers.
function machineOf(limit) {
  const over = (verb) => (...args) => ask("film", { verb, args });
  return limit > 0
    ? { limit, write: over("write"), play: over("play"), traces: over("traces") }
    : undefined;
}

const jobs = {
  async put({ gateway, file, options, filmLimit }) {
    const scratch = await openScratch();
    try {
      const host = new BudHost({
        gateway,
        file,
        scratch: scratch.handle,
        register: (registration) => ask("register", { registration }),
        progress: (progress) => postMessage({ kind: "progress", progress }),
        machine: machineOf(filmLimit),
      });
      return JSON.parse(await wasm.put(host, JSON.stringify(options)));
    } finally {
      await scratch.close();
    }
  },
  get({ gateway, object, key, filmLimit }) {
    return wasm.get(reading(gateway, filmLimit), object, key ?? undefined);
  },
  range({ gateway, object, start, end, filmLimit }) {
    return wasm.readRange(reading(gateway, filmLimit), object, start, end);
  },
};

function reading(gateway, filmLimit) {
  return new BudHost({
    gateway,
    register: () => Promise.reject(new Error("a reader registers nothing")),
    progress: (progress) => postMessage({ kind: "progress", progress }),
    output: (bytes) => postMessage({ kind: "bytes", bytes }, [bytes.buffer]),
    room: () => ask("room", {}),
    machine: machineOf(filmLimit),
  });
}

onmessage = async ({ data }) => {
  if (data.kind === "answer") {
    const waiting = owed.get(data.id);
    owed.delete(data.id);
    if (data.error === undefined) waiting?.resolve(data.value);
    else waiting?.reject(new Error(data.error));
    return;
  }
  try {
    await ready;
    postMessage({ kind: "done", value: await jobs[data.kind](data) });
  } catch (e) {
    postMessage({ kind: "failed", error: String(e?.message ?? e) });
  }
};

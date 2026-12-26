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

const jobs = {
  async put({ gateway, file, options }) {
    const scratch = await openScratch();
    try {
      const host = new BudHost({
        gateway,
        file,
        scratch: scratch.handle,
        register: (registration) => ask("register", { registration }),
        progress: (progress) => postMessage({ kind: "progress", progress }),
      });
      return JSON.parse(await wasm.put(host, JSON.stringify(options)));
    } finally {
      await scratch.close();
    }
  },
  get({ gateway, object, key }) {
    return wasm.get(reading(gateway), object, key ?? undefined);
  },
  range({ gateway, object, start, end }) {
    return wasm.readRange(reading(gateway), object, start, end);
  },
};

function reading(gateway) {
  return new BudHost({
    gateway,
    register: () => Promise.reject(new Error("a reader registers nothing")),
    progress: (progress) => postMessage({ kind: "progress", progress }),
    output: (bytes) => postMessage({ kind: "bytes", bytes }, [bytes.buffer]),
    room: () => ask("room", {}),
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

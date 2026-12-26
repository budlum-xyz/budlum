// B.U.D. for a page: one entry.
//
//   const bud = openBud({ gateway, register });
//   const stored = await bud.put(file, { class: "kale", days: 365, sealed: true });
//   const stream = bud.get(stored.object, { key: stored.key });
//
// With `machine: openMachine()` a content is stored as a QR video and a
// stored one is played, on the device.
//
// The file is coded and sealed in a worker of this page. The gateway
// carries symbols and learns no key.

export { openMachine } from "./machine.js";

const HEX_KEY = /^(0x)?[0-9a-f]{64}$/i;

function fresh32() {
  return Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
}

// `gateway`: the URL of a node's JSON-RPC. `register(registration)`: sign
// and send a `RegisterObject`, or a `RegisterFilm` when `registration.head`
// is there, with the wallet and resolve once a block holds
// it; `registration` names the record, the lifetime and the most to pay, and
// for a QR video the public objects it leans on (`sources`).
export function openBud({ gateway, register, machine }) {
  function start(message, on) {
    const worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
    const done = new Promise((resolve, reject) => {
      worker.onerror = (e) => {
        worker.terminate();
        reject(new Error(e.message || "the worker failed"));
      };
      worker.onmessage = async ({ data }) => {
        if (data.kind === "done" || data.kind === "failed") {
          worker.terminate();
          if (data.kind === "done") resolve(data.value);
          else reject(new Error(data.error));
        } else if (["register", "room", "film"].includes(data.kind)) {
          try {
            const answers = {
              room: () => on.room(),
              register: () => register(JSON.parse(data.registration)),
              film: () => machine[data.verb](...data.args),
            };
            const value = await answers[data.kind]();
            worker.postMessage({ kind: "answer", id: data.id, value: value ?? null });
          } catch (e) {
            worker.postMessage({ kind: "answer", id: data.id, error: String(e?.message ?? e) });
          }
        } else {
          on[data.kind]?.(data);
        }
      };
    });
    worker.postMessage({ gateway, filmLimit: machine?.limit ?? 0, ...message });
    return { done, stop: () => worker.terminate() };
  }

  // A stream of checked bytes: it asks for more only as they are read.
  function reading(message, onProgress) {
    let wanted = null;
    let job;
    return new ReadableStream({
      start(controller) {
        job = start(message, {
          bytes: ({ bytes }) => controller.enqueue(bytes),
          progress: ({ progress }) => onProgress?.(progress),
          room: () => controller.desiredSize > 0
            ? undefined
            : new Promise((resolve) => { wanted = resolve; }),
        });
        job.done.then(() => controller.close(), (e) => controller.error(e));
      },
      pull() {
        wanted?.();
        wanted = null;
      },
      cancel() {
        job.stop();
      },
    }, { highWaterMark: 4 << 20, size: (chunk) => chunk.byteLength });
  }

  return {
    // Upload `file`. `sealed` is `true` for a fresh key or the key itself in
    // hex. `onSeal({ key, salt })` runs before a byte leaves the device: the
    // key alone opens the object, and with both an upload that was cut off
    // is finished (`sealed: key, salt, registered: true`).
    // `sources` names the public objects its QR video leans on: the version
    // before, or, to finish an upload, those its registration named.
    async put(file, { class: durability, days, sealed = false, salt, sources, registered = false, onProgress, onSeal }) {
      let key;
      if (sealed) {
        key = sealed === true ? fresh32() : sealed;
        salt ??= fresh32();
        if (!HEX_KEY.test(key) || !HEX_KEY.test(salt)) {
          throw new Error("a content key and a salt are 32 bytes in hex");
        }
        await onSeal?.({ key, salt });
      }
      const { done } = start(
        { kind: "put", file, options: { class: durability, days, key, salt, sources, registered } },
        { progress: ({ progress }) => onProgress?.(progress) },
      );
      const stored = await done;
      return key ? { ...stored, key } : stored;
    },

    // The content of `object` as a stream of checked bytes. The whole is
    // held to its content id at the end: a failure there errors the stream.
    get(object, { key, onProgress } = {}) {
      return reading({ kind: "get", object, key }, onProgress);
    },

    // Bytes `start..end` of a public object: what a player seeks with.
    read(object, start_, end, { onProgress } = {}) {
      return reading({ kind: "range", object, start: start_, end }, onProgress);
    },
  };
}

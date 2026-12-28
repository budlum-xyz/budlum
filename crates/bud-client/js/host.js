// What the wasm module asks of the worker it runs in: requests to the
// gateway, slices of the page's file, and one scratch file in the origin
// private file system. Everything that is not a request is synchronous,
// which a worker may do and a page may not.

const SCRATCH = "bud-client-scratch";

export class BudHost {
  // `register(json)` answers a promise that settles once a block holds the
  // registration; `room()` settles when the reader wants more bytes.
  // `machine`: `{ limit, write, play, traces }`, or nothing where no QR video
  // is written or played.
  constructor({ gateway, file, scratch, register, progress, output, room, machine }) {
    this.machine = machine ?? null;
    this.gateway = gateway;
    this.file = file ?? null;
    this.scratch = scratch ?? null;
    this.onRegister = register;
    this.onProgress = progress ?? (() => {});
    this.onOutput = output ?? (() => {});
    this.room = room ?? (() => Promise.resolve());
    this.reader = file ? new FileReaderSync() : null;
    this.nextId = 1;
  }

  async callAll(methods, params) {
    await this.room();
    return Promise.all(methods.map((method, i) => this.#call(method, params[i])));
  }

  async #call(method, params) {
    const id = this.nextId++;
    try {
      const answer = await fetch(this.gateway, {
        method: "POST",
        headers: { "content-type": "application/json" },
        // The parameter object is JSON already.
        body: `{"jsonrpc":"2.0","id":${id},"method":${JSON.stringify(method)},"params":[${params}]}`,
      });
      if (answer.status === 429) return refusal("rate limit");
      if (!answer.ok) return refusal(`the gateway answered ${answer.status}`);
      return await answer.text();
    } catch (e) {
      return refusal(String(e?.message ?? e));
    }
  }

  register(registration) {
    return this.onRegister(registration);
  }

  wait(millis) {
    return new Promise((resolve) => setTimeout(resolve, millis));
  }

  progress(progress) {
    this.onProgress(JSON.parse(progress));
  }

  get sourceLength() {
    return this.file ? this.file.size : 0;
  }

  readSource(offset, len) {
    return new Uint8Array(this.reader.readAsArrayBuffer(this.file.slice(offset, offset + len)));
  }

  clearScratch() {
    this.scratch.truncate(0);
  }

  writeScratch(offset, bytes) {
    if (this.scratch.write(bytes, { at: offset }) !== bytes.length) {
      throw new Error("the browser's storage is full");
    }
  }

  readScratch(offset, len) {
    const bytes = new Uint8Array(len);
    return bytes.subarray(0, this.scratch.read(bytes, { at: offset }));
  }

  get filmLimit() {
    return this.machine?.limit ?? 0;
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
    this.onOutput(bytes);
  }
}

function refusal(message) {
  return JSON.stringify({ error: { message } });
}

// The scratch file of one upload. Each has its own name, so two tabs work
// side by side; `close` removes it.
export async function openScratch() {
  const root = await navigator.storage.getDirectory();
  const name = `${SCRATCH}-${crypto.randomUUID()}`;
  const entry = await root.getFileHandle(name, { create: true });
  const handle = await entry.createSyncAccessHandle();
  return {
    handle,
    async close() {
      handle.close();
      await root.removeEntry(name);
    },
  };
}

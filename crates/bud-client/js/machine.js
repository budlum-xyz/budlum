// The QR video machine for a page: one desk and its hands, in workers of
// their own. A worker that falls takes its crew with it: the work in hand
// fails, and the next one finds a new crew.

const PHONE = 160 << 20;
const DESKTOP = 500 << 20;

function here() {
  const cores = globalThis.navigator?.hardwareConcurrency ?? 2;
  // A page is not told how much memory there is; phones say they are.
  const phone = /Android|iPhone|iPad|Mobile/.test(globalThis.navigator?.userAgent ?? "");
  return { hands: Math.max(1, Math.min(8, cores - 1)), limit: phone ? PHONE : DESKTOP };
}

const startWorker = () =>
  new Worker(new URL("./machine-worker.js", import.meta.url), { type: "module" });

export class Machine {
  #module;
  #start;
  #hands;
  #crew = null;
  #line = Promise.resolve();
  #nextId = 1;

  // `module`: a promise of the compiled `bud_web.wasm`. `limit`: the longest
  // content in bytes. `start` makes a worker.
  constructor({ module, limit, hands, start = startWorker }) {
    const device = here();
    this.#module = module;
    this.#start = start;
    this.#hands = hands ?? device.hands;
    this.limit = limit ?? device.limit;
  }

  write(content, sources) {
    return this.#ask("write", [content, sources]);
  }

  play(film, sources) {
    return this.#ask("play", [film, sources]);
  }

  traces(content) {
    return this.#ask("traces", [content]);
  }

  // A film to show: `hold` it, draw each `picture`, `see` what the screen
  // shows, and `seen` gives the content back. One film at a time.
  hold(film) {
    return this.#ask("hold", [film]);
  }

  picture(line, first) {
    return this.#ask("picture", [line, first]);
  }

  see(line, side, cells) {
    return this.#ask("see", [line, side, cells]);
  }

  seen(sources) {
    return this.#ask("seen", [sources]);
  }

  // Start the crew before the first file needs it.
  warm() {
    this.#line = this.#line.then(() => this.#stand()).catch(() => {});
    return this.#line;
  }

  close() {
    this.#dismiss(new Error("the machine was closed"));
  }

  // The desk holds one content at a time: work waits for the one before.
  #ask(verb, args) {
    const done = this.#line.then(async () => {
      const crew = await this.#stand();
      const id = this.#nextId++;
      return new Promise((yes, no) => {
        crew.waiting.set(id, { yes, no });
        crew.desk.postMessage({ id, verb, args });
      });
    });
    this.#line = done.catch(() => {});
    return done;
  }

  #dismiss(why, crew = this.#crew) {
    if (!crew) return;
    if (crew === this.#crew) this.#crew = null;
    crew.workers.forEach((w) => w.terminate());
    crew.fell(why);
    for (const { no } of crew.waiting.values()) no(why);
    crew.waiting.clear();
  }

  async #stand() {
    if (this.#crew) {
      await this.#crew.ready;
      return this.#crew;
    }
    const module = await this.#module;
    const crew = { workers: [], waiting: new Map(), desk: null, ready: null, fell: null };
    this.#crew = crew;
    const fallen = new Promise((_, no) => { crew.fell = no; });
    fallen.catch(() => {});
    const worker = (role, ports) => {
      const w = this.#start();
      crew.workers.push(w);
      const ready = new Promise((yes) => {
        w.onmessage = ({ data }) => {
          if (data.ready) {
            yes();
            return;
          }
          const why = new Error(data.error);
          const asked = crew.waiting.get(data.id);
          crew.waiting.delete(data.id);
          if (data.error === undefined) asked?.yes(data.value);
          else asked?.no(why);
          if (data.fell || (data.error !== undefined && !asked)) this.#dismiss(why, crew);
        };
      });
      w.onerror = (e) => this.#dismiss(new Error(e?.message || "the machine's worker stopped"), crew);
      w.postMessage({ role, module, ...ports }, Object.values(ports).flat());
      return ready;
    };
    const channels = Array.from({ length: this.#hands }, () => new MessageChannel());
    const all = channels.map((c) => worker("hand", { port: c.port1 }));
    all.push(worker("desk", { ports: channels.map((c) => c.port2) }));
    crew.desk = crew.workers.at(-1);
    crew.ready = Promise.race([Promise.all(all), fallen]);
    await crew.ready;
    return crew;
  }
}

// The machine of the module at `url`, fetched once and compiled as it comes.
export function openMachine({ url = new URL("../pkg/bud_web.wasm", import.meta.url), ...options } = {}) {
  const module = fetch(url).then(async (answer) => {
    if (!answer.ok) throw new Error(`the machine's module answered ${answer.status}`);
    return WebAssembly.compile(await answer.arrayBuffer());
  });
  module.catch(() => {});
  return new Machine({ module, ...options });
}

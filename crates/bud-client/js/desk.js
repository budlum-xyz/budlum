// The machine's desk: it holds the contents, cuts the work into jobs, hands
// them out and puts the answers together. `hands` do the jobs; without any
// the desk does them itself. Runs in a worker (`machine-worker.js`) or, for a
// test, wherever it is made.
//
// `module` is the compiled `crates/bud-web`: numbered buffers and verbs.

const CONTENT = 0, OBJECT = 1, FILM = 2, PICTURE = 4, HASH = 5, WHY = 6, JOB = 7, ANSWER = 8, MISSED = 9;
// How a content is opened: at once, every place checked, left closed.
const QUICK = 0, CLOSED = 1, CHECKED = 2;
// Photographs are opened up to so many bytes together, as `bud-qrv` does.
const PHOTOS = 256 << 20;

// The module's exports with its buffers as arrays. A page that shows the
// scenes passes its own `scene`; here nobody watches.
export async function instance(module) {
  const page = { scene: () => 0, show() {}, passed() {} };
  const made = await WebAssembly.instantiate(module, { page });
  const x = (made.instance ?? made).exports;
  const memory = () => new Uint8Array(x.memory.buffer);
  const get = (slot) => {
    const at = x.at(slot);
    return memory().slice(at, at + x.size(slot));
  };
  const put = (slot, bytes) => {
    const at = x.room(slot, bytes.length);
    memory().set(bytes, at);
  };
  const must = (answer) => {
    if (answer < 0) throw new Error(new TextDecoder().decode(get(WHY)));
    return answer;
  };
  return { x, get, put, must };
}

// Do one job in `m`: what a hand does, and the desk without hands.
export function work(m, job) {
  m.put(JOB, job);
  m.must(m.x.work());
  const answer = m.get(ANSWER);
  const missed = m.get(MISSED);
  m.x.room(ANSWER, 0);
  m.x.room(MISSED, 0);
  return { answer, missed };
}

export class Desk {
  #m;
  #hands;

  // `hands`: functions that take a job and promise its `{ answer, missed }`.
  static async open(module, hands = []) {
    const desk = new Desk();
    desk.#m = await instance(module);
    desk.#hands = hands.length > 0 ? hands : [async (job) => work(desk.#m, job)];
    return desk;
  }

  // `count` jobs: each hand takes the next one as it is free.
  async #each(count, ask, done) {
    const { x, get, put } = this.#m;
    let next = 0;
    await Promise.all(this.#hands.slice(0, count).map(async (hand) => {
      while (next < count) {
        const k = next++;
        ask(k);
        const { answer, missed } = await hand(get(JOB));
        put(ANSWER, answer);
        put(MISSED, missed);
        done(k);
      }
    }));
    x.room(ANSWER, 0);
    x.room(MISSED, 0);
  }

  // Places of a content: a long film or photograph goes in pieces, the
  // others are one job each.
  async #places(count, { cut, piece, whole, one, done }) {
    const plain = [];
    for (let k = 0; k < count; k++) {
      const pieces = cut(k);
      if (pieces > 0) {
        await this.#each(pieces, (j) => piece(k, j), (j) => this.#m.x.piece_done(j));
        whole(k);
      } else {
        plain.push(k);
      }
    }
    await this.#each(plain.length, (i) => one(plain[i]), (i) => done(plain[i]));
  }

  #hash() {
    this.#m.x.hash(CONTENT);
    return String(this.#m.get(HASH));
  }

  #stand(sources) {
    const { x, put } = this.#m;
    x.clear();
    for (const bytes of sources) {
      put(CONTENT, bytes);
      x.keep();
    }
  }

  // 0 when opening the content did not pay.
  async #lay(how) {
    const { x, must } = this.#m;
    await this.#places(x.search(PHOTOS, how), {
      cut: x.spot_pieces,
      piece: x.spot_piece,
      whole: x.spot_whole,
      one: x.spot,
      done: x.spot_done,
    });
    await this.#each(must(x.plan()), (k) => x.lane(k), (k) => must(x.lane_done(k)));
    return must(x.finish());
  }

  // The content of the video in OBJECT, or of the one whose scenes were
  // read, into CONTENT. `lanes`: what its opening answered.
  async #read(lanes = this.#m.must(this.#m.x.load())) {
    const { x, must } = this.#m;
    await this.#each(lanes, (k) => x.read_lane(k), (k) => must(x.read_done(k)));
    await this.#each(must(x.join()), (k) => x.stack(k), (k) => x.stack_done(k));
    await this.#places(must(x.close()), {
      cut: x.pack_pieces,
      piece: x.pack_piece,
      whole: x.pack_whole,
      one: x.pack,
      done: x.pack_done,
    });
    must(x.whole_content());
  }

  // `content` as a QR video that comes back from its bytes alone; `null`
  // when no way of writing it does.
  async write(content, sources = []) {
    const { x, get, put } = this.#m;
    try {
      for (const how of [QUICK, CHECKED, CLOSED]) {
        try {
          this.#stand(sources);
          put(CONTENT, content);
          const want = this.#hash();
          x.beside_all();
          if (await this.#lay(how) === 0) await this.#lay(CLOSED);
          const film = get(OBJECT);
          await this.#read();
          if (this.#hash() === want) return film;
        } catch (e) {
          // Memory that ran out is the worker's end, not this content's.
          if (e instanceof WebAssembly.RuntimeError) throw e;
        }
      }
      return null;
    } finally {
      this.#stand([]);
    }
  }

  // The content of `film`, held to the root its cover names.
  async play(film, sources = []) {
    const { get, put } = this.#m;
    try {
      this.#stand(sources);
      put(OBJECT, film);
      await this.#read();
      return get(CONTENT);
    } finally {
      this.#stand([]);
    }
  }

  // Hold `film` to be shown: how many symbols it has.
  hold(film) {
    const { x, put, must } = this.#m;
    this.#stand([]);
    put(OBJECT, film);
    return must(x.hold_film());
  }

  // The picture of `line` symbols from symbol `first`: its side, and its
  // cells as red, green, blue and alpha.
  picture(line, first) {
    const { x, get, must } = this.#m;
    const side = must(x.coloured(line, first));
    return { side, cells: get(PICTURE) };
  }

  // Take the symbols of a picture that was seen: how many there were.
  see(line, side, cells) {
    const { x, put, must } = this.#m;
    put(FILM, cells);
    return must(x.uncolour(line, side));
  }

  // The content, from the pictures seen and nothing else.
  async seen(sources = []) {
    const { x, get, must } = this.#m;
    try {
      this.#stand(sources);
      await this.#read(must(x.gathered()));
      return get(CONTENT);
    } finally {
      this.#stand([]);
    }
  }

  // What `content` is found by, as JSON.
  async traces(content) {
    const { x, get, put } = this.#m;
    put(CONTENT, content);
    x.leave();
    return new TextDecoder().decode(get(ANSWER));
  }

  // The first content should not wait for the browser's compiler.
  warm() {
    return this.#m.x.warm();
  }
}

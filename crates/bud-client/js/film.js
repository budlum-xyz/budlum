// A stored QR video shown on a page, and its content read back from the
// pictures the page showed.

// Symbols one picture may carry: all of the colours, the tones a camera
// tells apart, or black and white.
export const LINES = [24, 9, 6, 3, 1];

// How deep a video leans on videos, which the chain bounds as well.
const MAX_DEPTH = 16;

// The content of object `key`. `store.film(key)` answers `{ film, sources }`
// for a QR video and null for any other object, whose bytes `store.content`
// answers. A content met twice is played once.
export async function contentOf(machine, store, key, known = new Map(), depth = MAX_DEPTH) {
  if (known.has(key)) return known.get(key);
  if (depth === 0) throw new Error("the video leans on videos without end");
  const held = await store.film(key);
  const content = held === null
    ? await store.content(key)
    : await machine.play(held.film, await sourcesOf(machine, store, held.sources, known, depth));
  known.set(key, content);
  return content;
}

// The contents a video leans on.
export async function sourcesOf(machine, store, keys, known = new Map(), depth = MAX_DEPTH) {
  const out = [];
  for (const key of keys) out.push(await contentOf(machine, store, key, known, depth - 1));
  return out;
}

// Show `film` once, `line` symbols a picture, and read the content back from
// what `screen(side, cells, count)` says it shows: the cells as they came.
export async function restore(machine, film, sources, line, screen) {
  const count = await machine.hold(film);
  for (let first = 0; first < count; first += line) {
    const { side, cells } = await machine.picture(line, first);
    const shown = await screen(side, cells, { first, count });
    const read = await machine.see(line, side, shown);
    if (read === 0) throw new Error("the screen shows no symbol");
  }
  return machine.seen(sources);
}

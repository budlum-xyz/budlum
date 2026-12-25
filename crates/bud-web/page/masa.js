// Masa: içeriği tutar, işi parçalara böler, ellere dağıtır, gelenleri birleştirir.
// Film ve fotoğraf da parça parça gider: her parça ayrı bir elde yazılır ve okunur.
let x, hands = [], cur = 0, want = '';
const S = { content: 0, object: 1, film: 2, text: 3, picture: 4, hash: 5, why: 6, job: 7, answer: 8, missed: 9 };
const mem = () => new Uint8Array(x.memory.buffer);
const get = s => { const p = x.at(s); return mem().slice(p, p + x.size(s)); };
const put = (s, b) => { const p = x.room(s, b.length); mem().set(b, p); };
const must = r => { if (r < 0) throw Error(new TextDecoder().decode(get(S.why))); return r; };
const say = (o, t) => postMessage({ id: cur, ...o }, t || []);
const hex = b => Array.from(b, v => v.toString(16).padStart(2, '0')).join('');
const sha = s => { x.hash(s); return hex(get(S.hash)); };
const page = { scene: () => 0, show() {}, passed() {} };

// Bir işi elden ele: her el boşaldıkça sıradakini alır. El yoksa masa kendi yapar.
function hand(port) {
  let done = null; port.onmessage = e => { const d = done; done = null; d && d(e.data); };
  return (k, job) => new Promise((yes, no) => { done = m => m.why ? no(Error(m.why)) : yes(m); port.postMessage({ k, job }, [job.buffer]); });
}
async function own(k, job) { put(S.job, job); must(x.work()); return { k, answer: get(S.answer), missed: get(S.missed) }; }
async function each(n, ask, done, stage) {
  let next = 0, ready = 0; const crew = hands.length ? hands : [own];
  if (n) say({ t: 'stage', stage, n, i: 0 });
  await Promise.all(crew.slice(0, n).map(async h => {
    while (next < n) { const k = next++; ask(k); const r = await h(k, get(S.job)); put(S.answer, r.answer); put(S.missed, r.missed); done(k); say({ t: 'stage', stage, n, i: ++ready }); }
  }));
}
// Yerler: büyük film ya da fotoğraf tek başınaysa parçalara bölünür, ötekiler birer iştir.
async function places(n, cut, piece, whole, one, done, stage) {
  const plain = [];
  for (let k = 0; k < n; k++) {
    const p = cut ? cut(k) : 0;
    if (p) { await each(p, j => piece(k, j), j => x.piece_done(j), stage); whole(k); } else plain.push(k);
  }
  await each(plain.length, i => one(plain[i]), i => done(plain[i]), stage);
}
async function lay(photos, how) {
  const spots = x.search(photos, how);
  await places(spots, x.spot_pieces, x.spot_piece, x.spot_whole, x.spot, x.spot_done, 'open');
  const lanes = must(x.plan());
  await each(lanes, k => x.lane(k), k => must(x.lane_done(k)), 'write');
  return must(x.finish());
}
async function read(lanes) {
  await each(lanes, k => x.read_lane(k), k => must(x.read_done(k)), 'read');
  const stacks = must(x.join());
  await each(stacks, k => x.stack(k), k => x.stack_done(k), 'see');
  const packs = must(x.close());
  await places(packs, x.pack_pieces, x.pack_piece, x.pack_whole, x.pack, x.pack_done, 'pack');
  must(x.whole_content());
}
const facts = () => ({ len: x.size(S.content), object: x.size(S.object), frames: x.frames(), lanes: x.fact(3), straight: x.fact(4), refs: x.fact(5), opened: x.fact(6) === 1, shown: x.fact(0), there: x.fact(1), again: x.fact(2) });
const opened = t => { const hash = sha(S.content), r = { hash, same: want ? hash === want : null, ...facts(), seconds: (performance.now() - t) / 1000 }; r.bytes = get(S.content); return r; };

const ops = {
  async boot({ module, ports }) { const r = await WebAssembly.instantiate(module, { page }); x = (r.instance || r).exports; hands = (ports || []).map(hand); return {}; },
  // İçerik → nesne. Hiçbir şey kazandırmayan açma geri alınır.
  async make({ bytes }) {
    const t = performance.now(); put(S.content, new Uint8Array(bytes)); want = sha(S.content); x.nearest();
    let n = await lay(256 << 20, 0); if (n === 0) n = await lay(0, 1);
    return { hash: want, seconds: (performance.now() - t) / 1000, ...facts() };
  },
  // Bir içerik B.U.D. içinde durur: sonrakiler yalnız ondan farkını yazar.
  hold({ bytes }) { put(S.content, new Uint8Array(bytes)); x.keep(); return {}; },
  empty() { x.clear(); return {}; },
  // Nesne → renkli sahne: `line` QR tek karede, hücre başına dört bayt.
  scene({ line, first }) { const side = must(x.coloured(line, first)); return { side, cells: get(S.picture) }; },
  symbol({ i }) { const side = x.difference(i); return { side, modules: get(S.picture) }; },
  // Bütün filmi çizip geri oku; ölçü için.
  race({ line }) {
    const n = x.frames(); let draw = 0, look = 0, scenes = 0; x.unread();
    for (let i = 0; i < n; i += line) { let t = performance.now(); const side = must(x.coloured(line, i)); const c = get(S.picture); draw += performance.now() - t; put(S.film, c); t = performance.now(); must(x.uncolour(line, side)); look += performance.now() - t; scenes++; }
    x.unread(); return { scenes, draw, look };
  },
  // Yalnız renkli karelerden geri: nesne unutulur, sahneler okunur, içerik yeniden kurulur.
  async back({ line }) {
    const n = x.frames(), t = performance.now(), film = [];
    for (let i = 0; i < n; i += line) { const side = must(x.coloured(line, i)); film.push([side, get(S.picture)]); }
    x.forget(); x.unread();
    for (const [side, cells] of film) { put(S.film, cells); must(x.uncolour(line, side)); }
    await read(must(x.gathered())); return opened(t);
  },
  text() { x.write_text(); return { bytes: get(S.text) }; },
  head() { const all = x.text_head(); return { bytes: get(S.text), all }; },
  async untext({ bytes, any }) {
    const t = performance.now(); if (any) want = ''; put(S.text, new Uint8Array(bytes));
    if (x.read_text() < 0) throw Error('Bu metin B.U.D. metni değil ya da bir karakteri eksik.');
    await read(must(x.load())); return opened(t);
  }
};
onmessage = async e => { const m = e.data; cur = m.id; try { const r = await ops[m.op](m); cur = m.id; say({ t: 'ok', ...r }); } catch (err) { cur = m.id; say({ t: 'err', why: String(err && err.message || err) }); } };

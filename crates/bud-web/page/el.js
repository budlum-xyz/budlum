// Bir el: masadan aldığı işi yapar. Her iş kendi verisini taşır, el başka hiçbir şey bilmez.
let x;
const JOB = 7, ANSWER = 8, MISSED = 9, WHY = 6;
const mem = () => new Uint8Array(x.memory.buffer);
const get = s => { const p = x.at(s); return mem().slice(p, p + x.size(s)); };
const put = (s, b) => { const p = x.room(s, b.length); mem().set(b, p); };
const page = { scene: () => 0, show() {}, passed() {} };
onmessage = async e => {
  const m = e.data;
  if (m.warm) { if (x) x.warm(); return; }
  try {
    const r = await WebAssembly.instantiate(m.boot, { page }); x = (r.instance || r).exports;
    m.port.onmessage = work; postMessage({ t: 'ready' });
  } catch (err) { postMessage({ t: 'dead', why: String(err) }); }
};
function work(e) {
  const { k, job } = e.data, port = e.target;
  try {
    put(JOB, job);
    if (x.work() < 0) { port.postMessage({ k, why: new TextDecoder().decode(get(WHY)) }); return; }
    const answer = get(ANSWER), missed = get(MISSED); x.room(ANSWER, 0); x.room(MISSED, 0);
    port.postMessage({ k, answer, missed }, [answer.buffer, missed.buffer]);
  } catch (err) { port.postMessage({ k, why: String(err && err.message || err) }); }
}

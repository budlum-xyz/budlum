"use strict";
// Draws an object's frame stream as QR symbols on a canvas. The gateway
// sends the frames (`/o/<commitment>/frames`); every picture is drawn here,
// byte mode, error-correction level L, mask 0, from the same tables the
// tree's encoder reads (`CAP`, `ALIGN`, written above this line).
(() => {
  const MAGIC = "BUDFRMS1";
  const HEADER_LEN = 52;
  const QUIET = 4;

  function mul(x, y) {
    let z = 0;
    for (let i = 7; i >= 0; i--) {
      z = ((z << 1) ^ ((z >>> 7) * 0x11d)) & 0x1ff;
      z ^= ((y >>> i) & 1) * x;
    }
    return z & 0xff;
  }

  const divisors = new Map();
  function divisor(degree) {
    if (divisors.has(degree)) return divisors.get(degree);
    const r = new Array(degree).fill(0);
    r[degree - 1] = 1;
    let root = 1;
    for (let i = 0; i < degree; i++) {
      for (let j = 0; j < degree; j++) {
        r[j] = mul(r[j], root);
        if (j + 1 < degree) r[j] ^= r[j + 1];
      }
      root = mul(root, 2);
    }
    divisors.set(degree, r);
    return r;
  }

  function remainder(data, div) {
    const r = new Array(div.length).fill(0);
    for (const b of data) {
      const f = b ^ r.shift();
      r.push(0);
      for (let i = 0; i < div.length; i++) r[i] ^= mul(div[i], f);
    }
    return r;
  }

  function dataCodewords(v) {
    const c = CAP[v - 1];
    return c[2] * c[3] + c[4] * c[5];
  }

  function versionFor(len) {
    for (let v = 1; v <= 40; v++) {
      const bits = dataCodewords(v) * 8 - 4 - (v < 10 ? 8 : 16);
      if (Math.floor(bits / 8) >= len) return v;
    }
    throw new Error("a frame longer than one symbol");
  }

  function codewords(data, v) {
    const c = CAP[v - 1];
    const cap = dataCodewords(v) * 8;
    const bits = [];
    const push = (val, n) => {
      for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };
    push(4, 4);
    push(data.length, v < 10 ? 8 : 16);
    for (const b of data) push(b, 8);
    push(0, Math.min(4, cap - bits.length));
    while (bits.length % 8) bits.push(0);
    for (let pad = 0xec; bits.length < cap; pad ^= 0xec ^ 0x11) push(pad, 8);
    const bytes = [];
    for (let i = 0; i < bits.length; i += 8) {
      let x = 0;
      for (let j = 0; j < 8; j++) x = (x << 1) | bits[i + j];
      bytes.push(x);
    }
    const div = divisor(c[1]);
    const blocks = [];
    let at = 0;
    for (let i = 0; i < c[3] + c[5]; i++) {
      const n = i < c[3] ? c[2] : c[4];
      const d = bytes.slice(at, at + n);
      at += n;
      blocks.push([d, remainder(d, div)]);
    }
    const out = [];
    const longest = Math.max(c[2], c[4]);
    for (let i = 0; i < longest; i++) for (const [d] of blocks) if (i < d.length) out.push(d[i]);
    for (let i = 0; i < c[1]; i++) for (const [, e] of blocks) out.push(e[i]);
    return out;
  }

  function matrix(data, v) {
    const size = 17 + 4 * v;
    const m = Array.from({ length: size }, () => new Uint8Array(size));
    const fixed = Array.from({ length: size }, () => new Uint8Array(size));
    const set = (x, y, dark) => {
      m[y][x] = dark ? 1 : 0;
      fixed[y][x] = 1;
    };
    const bit = (b, i) => ((b >>> i) & 1) === 1;
    for (let i = 0; i < size; i++) {
      set(6, i, i % 2 === 0);
      set(i, 6, i % 2 === 0);
    }
    const finder = (cx, cy) => {
      for (let dy = -4; dy <= 4; dy++) {
        for (let dx = -4; dx <= 4; dx++) {
          const x = cx + dx;
          const y = cy + dy;
          if (x < 0 || y < 0 || x >= size || y >= size) continue;
          const d = Math.max(Math.abs(dx), Math.abs(dy));
          set(x, y, d !== 2 && d !== 4);
        }
      }
    };
    finder(3, 3);
    finder(size - 4, 3);
    finder(3, size - 4);
    const al = v === 1 ? [] : ALIGN[v - 1].filter((p) => p !== 0);
    const last = al.length - 1;
    for (let i = 0; i < al.length; i++) {
      for (let j = 0; j < al.length; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) continue;
        for (let dy = -2; dy <= 2; dy++) {
          for (let dx = -2; dx <= 2; dx++) {
            set(al[i] + dx, al[j] + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
          }
        }
      }
    }
    // Format information: level L (01), mask 0.
    const fdata = 1 << 3;
    let rem = fdata;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const fbits = ((fdata << 10) | rem) ^ 0x5412;
    for (let i = 0; i <= 5; i++) set(8, i, bit(fbits, i));
    set(8, 7, bit(fbits, 6));
    set(8, 8, bit(fbits, 7));
    set(7, 8, bit(fbits, 8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(fbits, i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(fbits, i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(fbits, i));
    set(8, size - 8, true);
    if (v >= 7) {
      let r = v;
      for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25);
      const vb = (v << 12) | r;
      for (let i = 0; i < 18; i++) {
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        set(a, b, bit(vb, i));
        set(b, a, bit(vb, i));
      }
    }
    const cw = codewords(data, v);
    let k = 0;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let vert = 0; vert < size; vert++) {
        for (let j = 0; j < 2; j++) {
          const x = right - j;
          const up = ((right + 1) & 2) === 0;
          const y = up ? size - 1 - vert : vert;
          if (!fixed[y][x] && k < cw.length * 8) {
            m[y][x] = (cw[k >>> 3] >>> (7 - (k & 7))) & 1;
            k++;
          }
        }
      }
    }
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) if (!fixed[y][x] && (x + y) % 2 === 0) m[y][x] ^= 1;
    }
    return m;
  }

  // The page's choices: colour planes (1 or 3), tiles (AxB, 1 to 4 each),
  // pixels a module and pictures a second.
  const params = new URLSearchParams(location.search);
  const planes = params.get("planes") === "3" ? 3 : 1;
  const tm = /^([1-4])x([1-4])$/.exec(params.get("tiles") || "1x1");
  const tilesX = tm ? Number(tm[1]) : 1;
  const tilesY = tm ? Number(tm[2]) : 1;
  const px = Math.min(8, Math.max(1, Number(params.get("px")) || 4));
  const fps = Math.min(60, Math.max(1, Number(params.get("fps")) || 10));
  const perPicture = planes * tilesX * tilesY;

  const status = document.getElementById("status");
  const canvas = document.getElementById("frames");
  const say = (text) => {
    status.textContent = text;
  };

  // A reader of exact byte counts over the response stream.
  function byteReader(stream) {
    const reader = stream.getReader();
    let buf = new Uint8Array(0);
    let done = false;
    return async (n) => {
      while (buf.length < n && !done) {
        const r = await reader.read();
        if (r.done) {
          done = true;
          break;
        }
        const next = new Uint8Array(buf.length + r.value.length);
        next.set(buf);
        next.set(r.value, buf.length);
        buf = next;
      }
      if (buf.length < n) return null;
      const out = buf.slice(0, n);
      buf = buf.slice(n);
      return out;
    };
  }

  function draw(symbols) {
    const v = versionFor(symbols[0].length);
    const size = 17 + 4 * v;
    const tile = (size + 2 * QUIET) * px;
    canvas.width = tile * tilesX;
    canvas.height = tile * tilesY;
    const ctx = canvas.getContext("2d");
    const img = ctx.createImageData(canvas.width, canvas.height);
    img.data.fill(255);
    symbols.forEach((wire, slot) => {
      const plane = Math.floor(slot / (tilesX * tilesY));
      const rest = slot % (tilesX * tilesY);
      const tx = rest % tilesX;
      const ty = Math.floor(rest / tilesX);
      const m = matrix(wire, v);
      for (let my = 0; my < size; my++) {
        for (let mx = 0; mx < size; mx++) {
          if (!m[my][mx]) continue;
          const x0 = tx * tile + (QUIET + mx) * px;
          const y0 = ty * tile + (QUIET + my) * px;
          for (let dy = 0; dy < px; dy++) {
            for (let dx = 0; dx < px; dx++) {
              const at = ((y0 + dy) * canvas.width + x0 + dx) * 4;
              if (planes === 1) {
                img.data[at] = 0;
                img.data[at + 1] = 0;
                img.data[at + 2] = 0;
              } else {
                img.data[at + plane] = 0;
              }
            }
          }
        }
      }
    });
    ctx.putImageData(img, 0, 0);
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  async function play() {
    const hex = location.pathname.split("/")[2] || "";
    const response = await fetch("/o/" + hex + "/frames");
    if (!response.ok || !response.body) {
      say("no frames: " + response.status);
      return false;
    }
    const read = byteReader(response.body);
    const head = await read(HEADER_LEN);
    if (!head || new TextDecoder().decode(head.slice(0, 8)) !== MAGIC) {
      say("not a frame stream");
      return false;
    }
    const view = new DataView(head.buffer);
    const count = Number(view.getBigUint64(12, true));
    let shown = 0;
    for (;;) {
      const symbols = [];
      while (symbols.length < perPicture) {
        const len = await read(4);
        if (!len) break;
        const wire = await read(new DataView(len.buffer).getUint32(0, true));
        if (!wire) break;
        symbols.push(wire);
      }
      if (symbols.length === 0) break;
      draw(symbols);
      shown += symbols.length;
      say(shown + " of " + count + " frames");
      await sleep(1000 / fps);
    }
    return shown === count;
  }

  (async () => {
    // The stream plays again from the start, so a camera that missed a
    // frame sees it on the next pass.
    for (;;) {
      if (!(await play())) return;
    }
  })();
})();

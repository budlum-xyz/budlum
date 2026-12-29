{
const $ = i => document.getElementById(i), sayi = n => Math.round(n).toLocaleString('tr-TR');
const yuzde = v => '%' + v.toLocaleString('tr-TR', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
const sn = s => s < 10 ? s.toLocaleString('tr-TR', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' saniye' : sayi(s) + ' saniye';
const KAC = [1, 3, 6, 9, 24], HIZ = 5, KARE = 30;
const HAL = { open: 'Dosyanın içi açılıyor', write: 'Kalan baytlar yazılıyor', read: 'Kareler okunuyor', see: 'QR kodlar okunuyor', pack: 'Dosya yeniden kuruluyor' };

// --- işçiler ---
let sira = 0; const bekler = new Map();
function masaKur() {
  const w = new Worker('masa.js');
  const ask = (op, o = {}, t = []) => new Promise((yes, no) => { const id = ++sira; bekler.set(id, { yes, no, hal: o.hal }); delete o.hal; w.postMessage({ id, op, ...o }, t); });
  w.onmessage = e => { const m = e.data, b = bekler.get(m.id); if (!b) return; if (m.t === 'stage') { b.hal && b.hal(m); return; } bekler.delete(m.id); m.t === 'err' ? b.no(Error(m.why)) : b.yes(m); };
  w.onerror = e => { for (const [k, b] of bekler) { bekler.delete(k); b.no(Error(e.message || 'işçi durdu')); } };
  return { ask, kapat: () => w.terminate() };
}
async function wasm(ad, ilerle) {
  const r = await fetch(ad); if (!r.ok) throw Error(ad + ' alınamadı');
  const boy = +r.headers.get('content-length') || 0, parca = []; let n = 0;
  if (r.body && r.body.getReader) { const o = r.body.getReader(); for (;;) { const { done, value } = await o.read(); if (done) break; parca.push(value); n += value.length; ilerle && ilerle(n, boy); } } else parca.push(await r.arrayBuffer());
  return WebAssembly.compile(await new Blob(parca).arrayBuffer());
}
const cubuk = v => { $('cubuk').className = v === null ? 'bitti' : ''; if (v !== null) $('cubuk').firstElementChild.style.transform = `scaleX(${Math.max(0, Math.min(1, v))})`; };
const hal = t => { $('hal').textContent = t; };
const asama = m => { hal(m.n > 1 ? `${HAL[m.stage]}: ${m.i} / ${m.n}` : HAL[m.stage] + '…'); cubuk(m.n ? m.i / m.n : 0); };

// --- durum ---
let masa, d = null, kac = 24, tek = -1, kare = 0, oynuyor = false, mesgul = false, inen = null, is = 0;
let tutulan = [];
const kilit = v => { mesgul = v; for (const b of document.querySelectorAll('#ornekler button,#eski,#geri,#kopya,#indir,#oynat,#kacli button,#bosalt')) b.disabled = v || (!d && !b.closest('#ornekler')); tutCiz(); };
function tutCiz() {
  const n = tutulan.length, var_ = d && tutulan.some(t => t.hash === d.hash);
  $('tut').textContent = var_ ? "B.U.D.'de duruyor" : "Bunu B.U.D.'de tut"; $('tut').disabled = mesgul || !d || var_; $('bosalt').hidden = !n;
  $('tutNe').textContent = n ? `Duran ${n > 1 ? sayi(n) + ' dosya' : 'dosya'}: ${tutulan.map(t => t.ad).slice(-3).join(', ')}. Kopyası ya da yeni hali yalnız farkını yazar.` : 'Tuttuğun dosyanın kopyası ya da yeni hali yalnız farkını yazar.';
}

// --- film ---
const tuval = $('film'), cizim = tuval.getContext('2d');
let sonKare = '';
async function kareCiz() {
  if (!d) return; const ne = `${is}:${kac}:${tek}:${kare}`; if (ne === sonKare) return; sonKare = ne;
  const ilk = kare * kac, var_ = Math.min(kac, d.frames - ilk);
  let side, im;
  if (tek >= 0 && tek < var_) {
    const s = await masa.ask('symbol', { i: ilk + tek }); side = s.side; im = new ImageData(side, side);
    for (let i = 0; i < side * side; i++) { const v = s.modules[i] ? 0 : 255; im.data[i * 4] = im.data[i * 4 + 1] = im.data[i * 4 + 2] = v; im.data[i * 4 + 3] = 255; }
  } else {
    const s = await masa.ask('scene', { line: kac, first: ilk }); side = s.side; im = new ImageData(new Uint8ClampedArray(s.cells.buffer, s.cells.byteOffset, side * side * 4), side);
  }
  if (ne !== sonKare) return;
  if (tuval.width !== side + 8) tuval.width = tuval.height = side + 8;
  cizim.fillStyle = '#fff'; cizim.fillRect(0, 0, side + 8, side + 8); cizim.putImageData(im, 4, 4);
  const n = kareSayisi(kac);
  $('kare').textContent = `Kare ${sayi(kare + 1)} / ${sayi(n)}`;
  $('kareNe').textContent = tek >= 0 && tek < var_ ? `${tek + 1}. QR tek başına: her telefon okur` : var_ > 1 ? `${var_} QR üst üste` : 'Tek QR';
}
const kareSayisi = k => Math.max(1, Math.ceil(d.frames / k));
let saat = 0;
function don(t) { if (!oynuyor) return; if (t - saat > 1000 / HIZ) { saat = t; kare = (kare + 1) % kareSayisi(kac); kareCiz(); } requestAnimationFrame(don); }
function oynat(v) { oynuyor = v && d && kareSayisi(kac) > 1; $('oynat').textContent = oynuyor ? 'Durdur' : 'Oynat'; $('oynat').hidden = !d || kareSayisi(kac) < 2; if (oynuyor) requestAnimationFrame(don); }

// --- renk ---
function kacliCiz() {
  $('kacli').innerHTML = KAC.map(k => `<button data-k="${k}" aria-pressed="${k === kac}">${k}<span>${d ? sayi(kareSayisi(k)) + ' kare' : ''}</span></button>`).join('');
  if (d && d.frames === 1) $('hiz').textContent = 'Bu içerik tek QR koda sığdı.';
  else if (d) { const a = kareSayisi(1) / KARE, b = kareSayisi(kac) / KARE; $('hiz').textContent = `Saniyede ${KARE} kareyle film ${sn(b)} sürer` + (kac > 1 ? `; tek tek gösterilseydi ${sn(a)}.` : '.'); }
}
// Her QR'ın rengi: 24'lüde kırmızının, yeşilin, mavinin en güçlü bitinden başlanır; 3, 6 ve 9'luda her kanal sırayla dolar.
const yer = k => kac === 24 ? [k % 3, k / 3 | 0] : [k / (kac / 3) | 0, k % (kac / 3)];
function bitlerCiz() {
  $('hepsi').hidden = tek < 0;
  if (kac === 1) { $('bitNe').textContent = 'Tek QR siyah beyazdır. Renk istersen 3, 6, 9 ya da 24 seç.'; $('bitler').innerHTML = ''; return; }
  $('bitNe').textContent = kac === 24 ? 'Her noktanın renk kodu 24 bittir ve her QR bir bitini taşır. Bu yüzden 16.777.216 birleşimin hepsinin kodu ayrıdır. Sırayı yalnız makine bilir. Bir numaraya dokun, o QR tek başına görünsün.' : `Her kanalda ${kac / 3} QR vardır: tonlar kameranın ayırabileceği kadar uzaktır. Bir numaraya dokun, o QR tek başına görünsün.`;
  const R = [[], [], []]; for (let k = 0; k < kac; k++) { const [c, b] = yer(k); R[c][b] = k; }
  $('bitler').innerHTML = R.map((r, c) => `<div>${['Kırmızı', 'Yeşil', 'Mavi'][c]}${r.map((k, b) => { const v = 1 - b * .09, t = c === 1 && b < 4 ? '#000' : '#fff', g = [`rgb(${198 * v | 0},20,30)`, `rgb(20,${190 * v * v | 0},60)`, `rgb(50,60,${235 * v | 0})`][c]; return `<button data-b="${k}" aria-pressed="${k === tek}" aria-label="${k + 1}. QR" style="background:${g};color:${t}">${k + 1}</button>`; }).join('')}</div>`).join('');
}

// --- sonuç ---
// Dosyanın kabı, ilk baytlarından.
function turu(b) {
  const at = (i, t) => [...t].every((c, k) => b[i + k] === c.charCodeAt(0));
  if (at(4, 'ftyp')) return ['heic', 'heix', 'mif1', 'msf1', 'avif'].some(m => at(8, m)) ? 'heic' : 'film';
  return b[0] === 26 && b[1] === 69 && b[2] === 223 || at(0, 'FLV') || at(0, 'RIFF') && at(8, 'AVI ') ? 'film' : '';
}
function goster(ad, boy) {
  const o = d.object, az = 100 - 100 * o / boy;
  $('adi').textContent = ad; $('bDosya').textContent = sayi(boy); $('yeni').textContent = $('bYeni').textContent = sayi(o);
  $('fark').textContent = az >= .05 ? `Dosyadan ${yuzde(az)} daha az. NFT'nin altına bu kadarı yazılır.` : 'Bu dosyada kazanılacak bir şey yok; olduğu gibi yazılır.';
  $('cYeni').style.transform = `scaleX(${Math.min(1, o / boy)})`; $('cEski').style.transform = 'scaleX(0)'; $('bEski').hidden = true; $('eski').hidden = false; $('eski').textContent = 'Aynı dosyada ölç';
  $('ne').textContent = neOldu(ad, boy); $('sure').textContent = `Yazmak ${sn(d.seconds)} sürdü.`;
}
function neOldu(ad, boy) {
  if (d.refs) return `B.U.D. içinde duran dosyaya dayandı: ${sayi(d.there)} bayt oradan alındı, yalnız kalanı yazıldı.`;
  const b = d.bas, tur = turu(b), foto = b[0] === 255 && b[1] === 216, png = b[0] === 137 && b[1] === 80;
  if (tur === 'heic') return d.opened ? 'Telefon fotoğrafı açıldı: her karar çevresinden tahmin edildi, yalnız şaşırtanı yazıldı.' : 'Bu fotoğraf olduğu gibi yazıldı.';
  if (tur === 'film') return d.opened ? 'Film açıldı: her karenin hareketi ve farkı yeniden tahmin edildi, yalnız tahminin şaştığı kadarı yazıldı.' : 'Bu film zaten çok sıkışık (H.264 ya da HEVC değil); olduğu gibi yazıldı.';
  if (foto) return d.opened ? 'Fotoğraf açıldı: her blok solundan, üstünden ve öteki renklerden tahmin edildi.' : 'Bu fotoğraf olduğu gibi yazıldı.';
  if (png) return d.opened ? 'Resmin paketi açıldı: her nokta çevresindeki 32 noktadan hesaplandı, yalnız sapması yazıldı.' : 'Bu resim olduğu gibi yazıldı.';
  return d.opened ? 'Paket açıldı, içi yazıldı.' : d.lanes ? 'Yazıda bir sonraki harf tahmin edildi, yalnız şaşırtanlar yazıldı.' : 'Bu dosya zaten sıkışık; olduğu gibi yazıldı.';
}
async function metinGoster() {
  const h = await masa.ask('head'); $('metin').textContent = new TextDecoder().decode(h.bytes);
  $('metinNe').textContent = `${sayi(h.all)} karakter${h.bytes.length === h.all ? ', tek satır' : ''}. Renk sırası metinde yazmaz, makine bilir.`;
}
function icerik(bytes, ad) {
  const k = $('icerik'); if (k.dataset.u) URL.revokeObjectURL(k.dataset.u); k.textContent = ''; k.dataset.u = '';
  const b = bytes, tur = b[0] === 255 && b[1] === 216 ? 'image/jpeg' : b[0] === 137 ? 'image/png' : b[0] === 71 && b[1] === 73 && b[2] === 70 ? 'image/gif' : turu(b) === 'heic' ? 'image/heic' : b[4] === 102 && b[5] === 116 && b[6] === 121 ? 'video/mp4' : '';
  if (tur) { const u = URL.createObjectURL(new Blob([b], { type: tur })); k.dataset.u = u; const e = document.createElement(tur[0] === 'v' ? 'video' : 'img'); e.src = u; if (tur[0] === 'v') { e.controls = e.playsInline = e.muted = e.loop = true; } else { e.alt = 'Geri açılan dosya'; e.onerror = () => { const p = document.createElement('pre'); p.textContent = `${sayi(b.length)} bayt. Bu tarayıcı bu resmi gösteremiyor; dosyanın kendisi tamam.`; e.replaceWith(p); }; } k.append(e); }
  else { let t = ''; try { t = new TextDecoder('utf-8', { fatal: true }).decode(b.subarray(0, 4096)); } catch { t = ''; } const p = document.createElement('pre'); p.textContent = t || `${sayi(b.length)} bayt`; k.append(p); }
  k.hidden = false; son = { bytes: b, ad };
  $('kaydet').hidden = !inen;
}
let son = null;

// --- işler ---
async function ac(bytes, ad) {
  if (mesgul) return; oynat(false); const boy = bytes.length; if (!boy) { hal('Bu dosya boş. İçinde bir şey olan bir dosya seç.'); return; }
  kilit(true); is++; tek = -1; kare = 0; cubuk(0); hal('Dosya okunuyor…'); const bas = bytes.slice(0, 16);
  $('icerik').hidden = $('kaydet').hidden = true; $('geriNe').textContent = '';
  asil = bytes.slice();
  try {
    const r = await masa.ask('make', { bytes: bytes.buffer, hal: asama }, [bytes.buffer]);
    d = { ...r, bas, boy, ad }; goster(ad, boy); kacliCiz(); bitlerCiz(); await kareCiz(); await metinGoster(); hal(`${ad} hazır.`); cubuk(null);
  } catch (e) { hal('Olmadı: ' + e.message + ' Başka bir dosya dene.'); cubuk(null); }
  kilit(false); oynat(!matchMedia('(prefers-reduced-motion:reduce)').matches);
}
let asil = null;
const yaz = t => new TextEncoder().encode(t);
async function ozet(b) { return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', b)), v => v.toString(16).padStart(2, '0')).join(''); }
// Bir dosya B.U.D.'de durur: sayfa da baytlarını saklar, önceki makine aynı koşulda ölçülsün diye.
async function tut(bytes, ad) {
  const hash = await ozet(bytes); if (tutulan.some(t => t.hash === hash)) return;
  await masa.ask('hold', { bytes: bytes.slice().buffer }); tutulan.push({ ad, bytes, hash });
}
async function eskiOlc() {
  if (mesgul || !asil) return; kilit(true); $('eski').textContent = 'Ölçülüyor…';
  try {
    const m = masaKur(); await m.ask('boot', { module: await (eskiModul ||= wasm('eski.wasm')), ports: [] });
    for (const t of tutulan) if (t.hash !== d.hash) await m.ask('hold', { bytes: t.bytes.slice().buffer });
    const b = asil.slice(), r = await m.ask('make', { bytes: b.buffer }, [b.buffer]); m.kapat();
    $('bEski').textContent = sayi(r.object); $('bEski').hidden = false; $('eski').hidden = true; $('cEski').style.transform = `scaleX(${Math.min(1, r.object / d.boy)})`;
    const f = 100 - 100 * d.object / r.object; $('fark').textContent = `Dosyadan ${yuzde(100 - 100 * d.object / d.boy)}, önceki makineden ${yuzde(Math.max(0, f))} daha az.`;
  } catch (e) { $('eski').textContent = 'Olmadı, yeniden dene'; }
  kilit(false);
}
let eskiModul = null;
async function geri(is_, ad) {
  if (mesgul) return; oynat(false); kilit(true); $('geriNe').className = 'n'; $('geriNe').textContent = 'Kareler okunuyor…';
  try {
    const r = await is_(m => { $('geriNe').textContent = m.n > 1 ? `${HAL[m.stage]}: ${m.i} / ${m.n}` : HAL[m.stage] + '…'; });
    icerik(r.bytes, ad); $('geriNe').textContent = r.same === false ? 'Dosya geldi ama aynı değil.' : r.same ? `Bit bit aynı: ${sayi(r.bytes.length)} bayt, ${sn(r.seconds)}.` : `Dosya geldi: ${sayi(r.bytes.length)} bayt, ${sn(r.seconds)}.`;
    $('geriNe').className = 'n ' + (r.same === false ? 'olmadi' : 'tamam'); return r;
  } catch (e) { $('geriNe').textContent = /nearest content/.test(e.message) ? "Bu metin B.U.D.'de duran bir dosyaya dayanıyor. Önce o dosyayı seç ve tut." : e.message; $('geriNe').className = 'n olmadi'; } finally { kilit(false); }
}

// --- olaylar ---
$('dosya').onchange = async e => { const f = e.target.files[0]; if (!f) return; e.target.value = ''; if (f.size > 200e6) { hal('Bu sayfada en çok 200 MB açılır. Daha küçük bir dosya seç.'); return; } ac(new Uint8Array(await f.arrayBuffer()), f.name); };
$('ornekler').onclick = async e => { const o = e.target.dataset && e.target.dataset.o; if (!o || mesgul) return; if (o === 'yazi') ac(yaz(YAZI), 'yazi.json'); else if (o === 'nft') ac(yaz(nft()), 'nft.txt'); else if (o === 'surum') { await tut(yaz(YAZI), 'yazi.json'); ac(yaz(YAZI.replace('Garden parçası.', 'Garden parçası, bugün açtı.')), 'yazi-2.json'); } else { hal('Örnek alınıyor…'); try { const r = await fetch(o); ac(new Uint8Array(await r.arrayBuffer()), o); } catch { hal('Örnek alınamadı. Bağlantını yokla ve yeniden dokun.'); } } };
$('kacli').onclick = e => { const b = e.target.closest('button'); if (!b || !d) return; kac = +b.dataset.k; tek = -1; kare = 0; kacliCiz(); bitlerCiz(); kareCiz(); oynat(oynuyor); };
$('bitler').onclick = e => { const b = e.target.closest('button'); if (!b || !d) return; const k = +b.dataset.b; tek = tek === k ? -1 : k; oynat(false); if (tek >= Math.min(kac, d.frames - kare * kac)) kare = 0; bitlerCiz(); kareCiz(); };
$('hepsi').onclick = () => { tek = -1; bitlerCiz(); kareCiz(); };
$('oynat').onclick = () => { tek = -1; bitlerCiz(); oynat(!oynuyor); };
$('eski').onclick = eskiOlc;
$('tut').onclick = async () => { if (mesgul || !asil) return; kilit(true); try { await tut(asil, d.ad); } catch (e) { hal('Tutulamadı: ' + e.message); } kilit(false); };
$('bosalt').onclick = async () => { if (mesgul) return; kilit(true); await masa.ask('empty'); tutulan = []; kilit(false); };
$('geri').onclick = () => geri(h => masa.ask('back', { line: kac, hal: h }), d.ad).then(r => { if (r) kareCiz(); });
$('metinDosya').onchange = async e => { const f = e.target.files[0]; if (!f) return; e.target.value = ''; const b = new Uint8Array(await f.arrayBuffer()); const r = await geri(h => masa.ask('untext', { bytes: b.buffer, any: true, hal: h }, [b.buffer]), 'dosya'); if (r) { d = { ...r, bas: r.bytes.slice(0, 16), boy: r.bytes.length, ad: 'dosya', object: r.object }; asil = r.bytes.slice(); goster('Dosya', r.bytes.length); kacliCiz(); bitlerCiz(); is++; kare = 0; kareCiz(); metinGoster(); kilit(false); } };
$('kopya').onclick = async () => { const b = $('kopya'); try { const t = await masa.ask('text'); await navigator.clipboard.writeText(new TextDecoder().decode(t.bytes)); b.textContent = 'Kopyalandı'; } catch { b.textContent = 'Kopyalanamadı'; } setTimeout(() => { b.textContent = 'Metni kopyala'; }, 1800); };
$('indir').onclick = async () => { const t = await masa.ask('text'); try { await inen.save({ filename: d.ad.replace(/\.[^.]*$/, '') + '-bud.txt', data: new Blob([t.bytes], { type: 'text/plain' }) }); } catch {} };
$('kaydet').onclick = async () => { try { await inen.save({ filename: son.ad, data: new Blob([son.bytes]) }); } catch {} };
document.addEventListener('dragover', e => e.preventDefault());
document.addEventListener('drop', async e => { e.preventDefault(); const f = e.dataTransfer.files[0]; if (f) ac(new Uint8Array(await f.arrayBuffer()), f.name); });
if (window.claude && claude.use) claude.use('downloads').then(v => { inen = v; $('indir').hidden = !v; if (son) $('kaydet').hidden = !v; }).catch(() => {});

// Zincire yazıldığı gibi: JSON'un içinde çizim, ikisi de harfe çevrilmiş.
const b64 = t => btoa(String.fromCharCode(...yaz(t)));
const nft = () => 'data:application/json;base64,' + b64(JSON.stringify({ name: 'Budlum Garden #7', description: 'B.U.D. içinde duran bir Garden parçası.', image: 'data:image/svg+xml;base64,' + b64(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 400"><rect width="400" height="400" fill="#000"/><g fill="none" stroke="#a9c096" stroke-width="6" stroke-linecap="round">${Array.from({ length: 9 }, (_, i) => `<path d="M200 360C${200 - i * 18} ${300 - i * 22} ${110 + i * 22} ${190 - i * 9} ${60 + i * 35} ${150 - Math.abs(4 - i) * -18}"/>`).join('')}</g><circle cx="200" cy="96" r="34" fill="#c9b4dc"/><text x="200" y="390" text-anchor="middle" font-family="sans-serif" font-size="18" fill="#eef1ea">Garden #7</text></svg>`), attributes: [{ trait_type: 'Zemin', value: 'Siyah' }, { trait_type: 'Yaprak', value: 'Adaçayı' }, { trait_type: 'Işık', value: 7 }] }));

const YAZI = JSON.stringify(Array.from({ length: 240 }, (_, i) => ({ name: `Budlum Garden #${i + 1}`, description: 'B.U.D. içinde duran bir Garden parçası.', image: `bud://${(i * 2654435761 >>> 0).toString(16).padStart(8, '0')}`, attributes: [{ trait_type: 'Zemin', value: ['Siyah', 'Adaçayı', 'Leylak', 'Toprak'][i * 7 % 4] }, { trait_type: 'Yaprak', value: ['Meşe', 'Çınar', 'Zeytin', 'Defne', 'Söğüt'][i * 11 % 5] }, { trait_type: 'Işık', value: i * 37 % 101 }] })), null, 1);

(async () => {
  try {
    const modul = await wasm('makine.wasm', (n, boy) => cubuk(boy ? n / boy : n / 3160000));
    hal('Makine ısınıyor…');
    const kacEl = Math.max(1, Math.min(6, (navigator.hardwareConcurrency || 2) - 1)), ports = [];
    await Promise.all(Array.from({ length: kacEl }, () => new Promise(yes => { const c = new MessageChannel(), w = new Worker('el.js'); w.onmessage = e => { if (e.data.t === 'ready') ports.push(c.port1); yes(); }; w.onerror = () => yes(); w.postMessage({ boot: modul, port: c.port2 }, [c.port2]); })));
    masa = masaKur(); await masa.ask('boot', { module: modul, ports }, ports);
    kilit(false); const r = await fetch('foto.jpg'); ac(new Uint8Array(await r.arrayBuffer()), 'foto.jpg');
  } catch (e) { hal('Makine bu tarayıcıda açılamadı: ' + e.message); }
})();
}

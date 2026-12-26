// The picture of a call in a browser: the first codec of AV1, VP9 and H.264
// that this browser encodes and every listener shows, at one quality. The
// caller says for every picture whether it goes, and whether it stands
// alone; a picture that does not go is not encoded.

const CODECS = [
  { name: 'av1', codec: 'av01.0.01M.08', quantizer: { av1: { quantizer: 120 } } },
  { name: 'vp9', codec: 'vp09.00.21.08', quantizer: { vp9: { quantizer: 36 } } },
  {
    name: 'h264', codec: 'avc1.42E01E', quantizer: { avc: { quantizer: 28 } },
    extra: { avc: { format: 'annexb' } },
  },
];

const configOf = (c, width, height) => ({
  codec: c.codec, width, height, framerate: 24, latencyMode: 'realtime',
  bitrateMode: 'quantizer', ...c.extra,
});

/** The names of the codecs this browser encodes and those it decodes. */
export async function canDo(width = 640, height = 360) {
  const encodes = [];
  const decodes = [];
  for (const c of CODECS) {
    const [e, d] = await Promise.all([
      VideoEncoder.isConfigSupported(configOf(c, width, height)).catch(() => ({})),
      VideoDecoder.isConfigSupported({ codec: c.codec }).catch(() => ({})),
    ]);
    if (e.supported) encodes.push(c.name);
    if (d.supported) decodes.push(c.name);
  }
  return { encodes, decodes };
}

/** The first codec this device encodes and every listener decodes. */
export function choose(encodes, listeners) {
  return CODECS.map((c) => c.name)
    .find((n) => encodes.includes(n) && listeners.every((l) => l.includes(n))) ?? null;
}

/**
 * Films `track`. `shot(nowMs)` answers 'skip', 'change' or 'key';
 * `onPicture(bytes, key, atMs)` gets what the encoder made.
 */
export function film(track, name, { width = 640, height = 360 }, shot, onPicture) {
  const c = CODECS.find((x) => x.name === name);
  const encoder = new VideoEncoder({
    output: (chunk) => {
      const bytes = new Uint8Array(chunk.byteLength);
      chunk.copyTo(bytes);
      onPicture(bytes, chunk.type === 'key', Math.round(chunk.timestamp / 1000));
    },
    error: console.error,
  });
  encoder.configure(configOf(c, width, height));
  const reader = new MediaStreamTrackProcessor({ track }).readable.getReader();
  (async () => {
    for (;;) {
      const { value: picture, done } = await reader.read();
      if (done) break;
      const what = shot(performance.now());
      if (what !== 'skip') {
        encoder.encode(picture, { keyFrame: what === 'key', ...c.quantizer });
      }
      picture.close();
    }
    await encoder.flush();
    encoder.close();
  })();
  return () => reader.cancel();
}

/** Shows pictures on a canvas; returns `show(bytes, key, atMs)`. */
export function screen(canvas, name) {
  const context = canvas.getContext('2d');
  const decoder = new VideoDecoder({
    output: (picture) => {
      canvas.width = picture.displayWidth;
      canvas.height = picture.displayHeight;
      context.drawImage(picture, 0, 0);
      picture.close();
    },
    error: console.error,
  });
  decoder.configure({
    codec: CODECS.find((x) => x.name === name).codec, optimizeForLatency: true,
  });
  return (bytes, key, atMs) => decoder.decode(new EncodedVideoChunk({
    type: key ? 'key' : 'delta', timestamp: atMs * 1000, data: bytes,
  }));
}

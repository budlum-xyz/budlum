// The voice of a call and of a voice message in a browser. The encoder is
// made and configured once and runs until the person stops: a pause leaves
// packets out, it does not start a file anew. The browser's own recorder is
// not used.

const RATE = 48000;
const PACKET_US = 60000;
const PACKET_BYTES = 240;

/**
 * Calls `onPacket(bytes, atMs)` for every 60 ms of `track`: 240 bytes of
 * Opus each, silence too. Returns `{ pause, resume, stop }`.
 */
export async function speak(track, onPacket, onError = console.error) {
  const encoder = new AudioEncoder({
    output: (chunk) => {
      const bytes = new Uint8Array(chunk.byteLength);
      chunk.copyTo(bytes);
      if (bytes.length === PACKET_BYTES) {
        onPacket(bytes, Math.round(chunk.timestamp / 1000));
      } else {
        onError(new Error(`a voice packet of ${bytes.length} bytes`));
      }
    },
    error: onError,
  });
  encoder.configure({
    codec: 'opus',
    sampleRate: RATE,
    numberOfChannels: 1,
    bitrate: 32000,
    bitrateMode: 'constant',
    opus: { frameDuration: PACKET_US, application: 'voip', signal: 'voice', usedtx: false },
  });

  const reader = new MediaStreamTrackProcessor({ track }).readable.getReader();
  let paused = false;
  let stopped = false;
  const done = (async () => {
    for (;;) {
      const { value: sound, done: over } = await reader.read();
      if (over || stopped) {
        sound?.close();
        break;
      }
      if (!paused) encoder.encode(sound);
      sound.close();
    }
    await encoder.flush();
    encoder.close();
  })();
  return {
    pause: () => { paused = true; },
    resume: () => { paused = false; },
    stop: async () => {
      stopped = true;
      await reader.cancel();
      await done;
    },
  };
}

/** The packets as one voice message: an 8-byte head and the packets. */
export function voiceMessage(packets) {
  const out = new Uint8Array(8 + packets.length * PACKET_BYTES);
  new Uint16Array(out.buffer, 0, 4).set([1, RATE / 1000, PACKET_US / 1000, PACKET_BYTES]);
  packets.forEach((packet, i) => out.set(packet, 8 + i * PACKET_BYTES));
  return out;
}

/** Plays a voice message; resolves when it is over. */
export async function hear(message, context = new AudioContext({ sampleRate: RATE })) {
  let at = context.currentTime + 0.1;
  const decoder = new AudioDecoder({
    output: (sound) => {
      const buffer = context.createBuffer(1, sound.numberOfFrames, sound.sampleRate);
      sound.copyTo(buffer.getChannelData(0), { planeIndex: 0, format: 'f32-planar' });
      const source = new AudioBufferSourceNode(context, { buffer });
      source.connect(context.destination);
      source.start(at);
      at += buffer.duration;
      sound.close();
    },
    error: (e) => { throw e; },
  });
  decoder.configure({ codec: 'opus', sampleRate: RATE, numberOfChannels: 1 });
  for (let i = 8, t = 0; i < message.length; i += PACKET_BYTES, t += PACKET_US) {
    decoder.decode(new EncodedAudioChunk({
      type: 'key', timestamp: t, duration: PACKET_US, data: message.subarray(i, i + PACKET_BYTES),
    }));
  }
  await decoder.flush();
  decoder.close();
  await new Promise((r) => { setTimeout(r, Math.max(0, at - context.currentTime) * 1000); });
}

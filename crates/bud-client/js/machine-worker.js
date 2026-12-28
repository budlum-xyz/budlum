// A worker of the machine: the desk, or one of its hands.
import { Desk, instance, work } from "./desk.js";

let desk;

// A hand over a port: one job at a time.
function overPort(port) {
  let settle;
  port.onmessage = ({ data }) => {
    const { yes, no } = settle;
    if (data.error === undefined) yes(data);
    else no(new Error(data.error));
  };
  return (job) => new Promise((yes, no) => {
    settle = { yes, no };
    port.postMessage(job, [job.buffer]);
  });
}

const roles = {
  async hand({ module, port }) {
    const m = await instance(module);
    m.x.warm();
    port.onmessage = ({ data }) => {
      try {
        const done = work(m, data);
        port.postMessage(done, [done.answer.buffer, done.missed.buffer]);
      } catch (e) {
        // A trap leaves the module unusable: the page starts a new crew.
        if (e instanceof WebAssembly.RuntimeError) throw e;
        port.postMessage({ error: String(e?.message ?? e) });
      }
    };
  },
  async desk({ module, ports }) {
    desk = await Desk.open(module, ports.map(overPort));
    desk.warm();
  },
};

onmessage = async ({ data }) => {
  try {
    if (data.role) {
      await roles[data.role](data);
      postMessage({ ready: true });
      return;
    }
    const value = await desk[data.verb](...data.args);
    postMessage({ id: data.id, value }, value?.buffer ? [value.buffer] : []);
  } catch (e) {
    postMessage({ id: data.id, error: String(e?.message ?? e), fell: e instanceof WebAssembly.RuntimeError });
  }
};

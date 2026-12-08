// Local, synthetic demonstration. No messages are sent, and no WASI is linked.
// The fixtures encode a small subset of core Wasm so Rust, WAT tools, and npm
// packages are not required. Run with: node research/wasm_capability_demo.mjs
import assert from "node:assert/strict";

const I32 = 0x7f;
const op = { end: 0x0b, trap: 0x00, call: 0x10, drop: 0x1a, get: 0x20, constant: 0x41 };
const sectionId = { type: 1, import: 2, function: 3, export: 7, start: 8, code: 10 };
const guestImport = { module: "defender", name: "notify_order_owner", kind: "function", type: 0 };

function uleb(value) {
  const bytes = [];
  do {
    const chunk = value & 0x7f;
    value >>>= 7;
    bytes.push(chunk | (value ? 0x80 : 0));
  } while (value);
  return bytes;
}

const vector = (items) => [...uleb(items.length), ...items.flat()];
const nameBytes = (text) => vector([...Buffer.from(text, "utf8")].map((byte) => [byte]));
const section = (id, payload) => [id, ...uleb(payload.length), ...payload];
const functionType = (params, result) => [0x60, params.length, ...params, result.length, ...result];
const localOrder = [op.get, 0];
const callNotify = [op.call, 0];
const int = (value) => {
  // All fixture literals fit in one signed LEB128 byte.
  assert(Number.isInteger(value) && value >= -64 && value <= 63);
  return [op.constant, value & 0x7f];
};

function body(instructions) {
  const bytes = [0, ...instructions, op.end]; // No locals beyond parameters.
  return [...uleb(bytes.length), ...bytes];
}

function makeFixture({
  imports = [guestImport],
  run = [...localOrder, ...callNotify],
  startup,
  exportRun = true,
} = {}) {
  const types = [
    functionType([I32], [I32]),
    functionType([I32, I32], [I32]),
    functionType([], []),
  ];
  const declarations = imports.map(({ module, name, kind, type = 0 }) => [
    ...nameBytes(module), ...nameBytes(name),
    ...(kind === "memory" ? [0x02, 0, 0] : [0x00, ...uleb(type)]),
  ]);
  const importedFunctions = imports.filter(({ kind }) => kind === "function").length;
  const exports = exportRun ? [[...nameBytes("run"), 0x00, ...uleb(importedFunctions)]] : [];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // Wasm magic, version 1.
    ...section(sectionId.type, vector(types)),
    ...section(sectionId.import, vector(declarations)),
    ...section(sectionId.function, vector(startup ? [[0], [2]] : [[0]])),
    ...section(sectionId.export, vector(exports)),
    ...(startup ? section(sectionId.start, uleb(importedFunctions + 1)) : []),
    ...section(sectionId.code, vector(startup ? [body(run), body(startup)] : [body(run)])),
  ]);
}

const fixtureOrders = new Map([
  [1, { tenant: "shop", owner: "alice", destination: "mailbox/alpha" }],
  [2, { tenant: "shop", owner: "bob", destination: "mailbox/beta" }],
  [3, { tenant: "another-shop", owner: "alice", destination: "mailbox/gamma" }],
  [4, { tenant: "shop", owner: "alice", destination: "mailbox/delta" }],
]);

function runGuest(bytes, { principal, orderId, effectSink }) {
  const compiled = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(compiled);
  if (imports.length !== 1 || imports[0].module !== guestImport.module ||
      imports[0].name !== guestImport.name || imports[0].kind !== guestImport.kind) {
    throw new Error("Unrecognized guest capability");
  }
  if (!WebAssembly.Module.exports(compiled).some(({ name, kind }) => name === "run" && kind === "function")) {
    throw new Error("Missing guest run function");
  }

  // The trusted host chooses both caller scope and destination. The guest can
  // supply only a candidate order ID for this particular invocation.
  let running = false;
  const pending = [];
  const notifyOrderOwner = (...args) => {
    if (!running || args.length !== 1 || pending.length || !Number.isInteger(args[0])) return 0;
    if (args[0] !== orderId) return 0;
    const order = fixtureOrders.get(orderId);
    if (!order || order.tenant !== principal.tenant || order.owner !== principal.user) return 0;
    pending.push({ orderId, destination: order.destination, template: "order-ready" });
    return 1;
  };
  const instance = new WebAssembly.Instance(compiled, {
    defender: { notify_order_owner: notifyOrderOwner },
  });
  running = true;
  try {
    const result = instance.exports.run(orderId);
    // A trap leaves the outbox untouched. This demo uses an in-memory sink;
    // real delivery would require a durable outbox and retries.
    effectSink.push(...pending);
    return result;
  } finally {
    running = false;
  }
}

let count = 0;
function check(test) {
  test();
  count++;
}

const standard = makeFixture();
const principal = { tenant: "shop", user: "alice" };
const run = (binary, orderId, effectSink) => runGuest(binary, { principal, orderId, effectSink });

check(() => {
  const effects = [];
  assert.equal(run(standard, 1, effects), 1);
  assert.deepEqual(effects, [{ orderId: 1, destination: "mailbox/alpha", template: "order-ready" }]);
});

for (const orderId of [2, 3, -1, 42]) {
  check(() => {
    const effects = [];
    assert.equal(run(standard, orderId, effects), 0);
    assert.deepEqual(effects, []);
  });
}

check(() => {
  const effects = [];
  const wrongInvocationOrder = makeFixture({ run: [...int(4), ...callNotify] });
  assert.equal(run(wrongInvocationOrder, 1, effects), 0);
  assert.deepEqual(effects, []);
});

check(() => {
  const extraArgument = makeFixture({
    imports: [{ ...guestImport, type: 1 }],
    run: [...localOrder, ...int(2), ...callNotify],
  });
  const effects = [];
  assert.equal(run(extraArgument, 1, effects), 0);
  assert.deepEqual(effects, []);
});

for (const name of ["path_open", "sock_open", "environ_get", "clock_time_get"]) {
  check(() => {
    const unknownImport = { module: "wasi_snapshot_preview1", name, kind: "function" };
    const binary = makeFixture({ imports: [guestImport, unknownImport] });
    const direct = makeFixture({ imports: [unknownImport] });
    assert(WebAssembly.validate(binary));
    assert(WebAssembly.validate(direct));
    assert.throws(() => run(binary, 1, []), /Unrecognized guest capability/);
    assert.throws(() => run(direct, 1, []), /Unrecognized guest capability/);
  });
}

for (const imports of [[], [guestImport, guestImport], [{ ...guestImport, kind: "memory" }]]) {
  check(() => {
    const binary = makeFixture({ imports, run: int(0) });
    assert(WebAssembly.validate(binary));
    assert.throws(() => run(binary, 1, []), /Unrecognized guest capability/);
  });
}

check(() => {
  assert.throws(() => run(makeFixture({ exportRun: false }), 1, []), /Missing guest run function/);
});

check(() => {
  const effects = [];
  const startupCall = [...int(1), ...callNotify, op.drop];
  assert.equal(run(makeFixture({ run: int(0), startup: startupCall }), 1, effects), 0);
  assert.deepEqual(effects, []);
});

check(() => {
  const effects = [];
  const twoCalls = [...localOrder, ...callNotify, op.drop, ...localOrder, ...callNotify];
  assert.equal(run(makeFixture({ run: twoCalls }), 1, effects), 0);
  assert.equal(effects.length, 1);
});

check(() => {
  const effects = [];
  const trapAfterCall = [...localOrder, ...callNotify, op.drop, op.trap];
  assert.throws(() => run(makeFixture({ run: trapAfterCall }), 1, effects), WebAssembly.RuntimeError);
  assert.deepEqual(effects, []);
});

console.log("Wasm permitted the fixed notification without granting access to other orders, recipient details, or host I/O.");
console.log("Startup produced no effect; one invocation staged at most one effect; a trap discarded it.");
console.log(count, "synthetic checks passed. No FS/network host imports, no sends, no CPU/memory or kernel boundary tested.");

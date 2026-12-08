import assert from "node:assert/strict";
import test from "node:test";

import { executeGuest, MAX_GUEST_BYTES, MAX_GUEST_MEMORY_PAGES } from "../runtime/guest.mjs";

const HEADER = [0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0];
const I32 = 0x7f;
const I64 = 0x7e;
const grant = { module: "defender", name: "notify_owner", parameterType: 0 };
const CALL_NOTIFY = [0x20, 0, 0x10, 0];
const DROP = 0x1a;
const TRAP = 0x00;
const zero = [0x41, 0];
const one = [0x41, 1];
const denied = { status: "denied", notify: false };
const ok = (notify) => ({ status: "ok", notify });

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
const name = (value) => [...uleb(Buffer.byteLength(value)), ...Buffer.from(value)];
const section = (id, bytes) => [id, ...uleb(bytes.length), ...bytes];
const type = (parameters, results) => [0x60, ...vector(parameters), ...vector(results)];

function body(instructions, locals = [0]) {
  const expression = [...locals, ...instructions, 0x0b];
  return [...uleb(expression.length), ...expression];
}

function fixture({
  imports = [grant], run = CALL_NOTIFY, runType = 0, exportName = "run",
  exportImported = false, start, memory, table, locals,
} = {}) {
  const declarations = imports.map((entry) => [
    ...name(entry.module), ...name(entry.name),
    ...(entry.memory ? [0x02, 1, 0, 1] : [0x00, ...uleb(entry.parameterType)]),
  ]);
  const importedFunctions = imports.filter((entry) => !entry.memory).length;
  const types = [
    type([I32], [I32]), type([I32, I32], [I32]), type([], []), type([I64], [I32]),
  ];
  return Uint8Array.from([
    ...HEADER,
    ...section(1, vector(types)),
    ...section(2, vector(declarations)),
    ...section(3, vector(start ? [[runType], [2]] : [[runType]])),
    ...(table ? section(4, vector([table])) : []),
    ...(memory ? section(5, vector([memory])) : []),
    ...section(7, vector([[...name(exportName), 0x00, ...uleb(exportImported ? 0 : importedFunctions)]])),
    ...(start ? section(8, uleb(importedFunctions + 1)) : []),
    ...section(10, vector(start ? [body(run, locals), body(start)] : [body(run, locals)])),
  ]);
}

function wasmDenied(name, binary) {
  test(name, async () => {
    assert(WebAssembly.validate(binary), "negative control must be a valid WebAssembly module");
    assert.deepEqual(await executeGuest(binary, 42), denied);
  });
}

test("stages one notification for the trusted handle", async () => {
  assert.deepEqual(await executeGuest(fixture(), 42), ok(true));
  assert.deepEqual(await executeGuest(fixture(), 0), ok(true));
  assert.deepEqual(await executeGuest(fixture(), 0x7fffffff), ok(true));
});

test("permits no-import guests and permits discarding a staged intent", async () => {
  assert.deepEqual(await executeGuest(fixture({ imports: [], run: zero }), 42), ok(false));
  assert.deepEqual(await executeGuest(fixture({ run: [...CALL_NOTIFY, DROP, ...zero] }), 42), ok(false));
});

test("valid explicitly bounded storage and table pass the envelope", async () => {
  const memory = [1, 0, ...uleb(MAX_GUEST_MEMORY_PAGES)];
  const table = [0x70, 1, 0, ...uleb(128)];
  assert.deepEqual(await executeGuest(fixture({ memory, table }), 42), ok(true));
});

wasmDenied("a different notifier handle denies the entire invocation",
  fixture({ run: [0x41, 11, ...CALL_NOTIFY.slice(2)] }));
wasmDenied("a second call invalidates the previously staged effect",
  fixture({ run: [...CALL_NOTIFY, DROP, ...CALL_NOTIFY] }));
wasmDenied("a trap after a call discards the staged effect",
  fixture({ run: [...CALL_NOTIFY, DROP, TRAP] }));
wasmDenied("a guest cannot claim an effect it did not stage",
  fixture({ run: one }));
wasmDenied("a guest cannot return arbitrary result values",
  fixture({ run: [0x41, 17] }));

for (const capability of ["path_open", "sock_open", "environ_get", "clock_time_get"]) {
  const unknown = { module: "wasi_snapshot_preview1", name: capability, parameterType: 0 };
  wasmDenied("rejects sole unsupported import " + capability, fixture({ imports: [unknown] }));
  wasmDenied("rejects additional unsupported import " + capability, fixture({ imports: [grant, unknown] }));
}

wasmDenied("rejects duplicate allowed imports", fixture({ imports: [grant, grant] }));
wasmDenied("rejects a host memory import even under the allowed name",
  fixture({ imports: [{ ...grant, memory: true }], run: zero }));
wasmDenied("rejects an allowed import with an extra parameter",
  fixture({ imports: [{ ...grant, parameterType: 1 }], run: zero }));
wasmDenied("rejects an allowed import with a different value type",
  fixture({ imports: [{ ...grant, parameterType: 3 }], run: zero }));
wasmDenied("requires the run export", fixture({ exportName: "another" }));
wasmDenied("rejects a run export with the wrong signature", fixture({ runType: 1 }));
wasmDenied("rejects a run export pointing at the imported function",
  fixture({ exportImported: true }));
wasmDenied("rejects modules with a start function", fixture({ start: [0x41, 42, 0x10, 0, DROP] }));
wasmDenied("rejects memory without an explicit upper bound", fixture({ memory: [0, 0] }));
wasmDenied("rejects memory exceeding the limit", fixture({ memory: [1, 0, ...uleb(MAX_GUEST_MEMORY_PAGES + 1)] }));
wasmDenied("rejects shared linear memory", fixture({ memory: [3, 0, 1] }));
wasmDenied("rejects tables without an explicit upper bound", fixture({ table: [0x70, 0, 0] }));
wasmDenied("rejects tables exceeding the limit", fixture({ table: [0x70, 1, 0, ...uleb(129)] }));
wasmDenied("rejects an excessive local variable count", fixture({ locals: [1, ...uleb(2049), I32] }));

test("rejects a valid binary larger than the byte limit", async () => {
  const customPayload = [...name("metadata"), ...new Uint8Array(MAX_GUEST_BYTES)];
  const binary = Uint8Array.from([...fixture(), ...section(0, customPayload)]);
  assert(WebAssembly.validate(binary));
  assert(binary.byteLength > MAX_GUEST_BYTES);
  assert.deepEqual(await executeGuest(binary, 42), denied);
});

test("rejects invalid handles and malformed or truncated input without detail", async () => {
  const binary = fixture();
  for (const handle of [-1, 0x80000000, 1.5, "42", NaN]) {
    assert.deepEqual(await executeGuest(binary, handle), denied);
  }
  for (let length = 0; length < binary.byteLength; length++) {
    assert.deepEqual(await executeGuest(binary.slice(0, length), 42), denied);
  }
  assert.deepEqual(await executeGuest(binary.buffer, 42), denied);
});

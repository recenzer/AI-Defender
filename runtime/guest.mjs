// A deliberately small core WebAssembly profile. Run this executor in a
// terminable worker: WebAssembly itself does not bound instruction count.
export const MAX_GUEST_BYTES = 64 * 1024;
export const MAX_GUEST_MEMORY_PAGES = 256;

const HEADER = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
const MAX_FUNCTIONS = 512;
const MAX_LOCALS = 2048;
const MAX_TABLE_ENTRIES = 128;
const I32 = 0x7f;
const NUMBER_TYPES = new Set([I32, 0x7e, 0x7d, 0x7c]);
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function requireValid(condition) {
  if (!condition) throw new Error("Guest is outside the permitted WebAssembly profile");
}

class Reader {
  constructor(bytes) {
    this.bytes = bytes;
    this.offset = 0;
  }

  done() {
    return this.offset === this.bytes.length;
  }

  byte() {
    requireValid(!this.done());
    return this.bytes[this.offset++];
  }

  u32() {
    let value = 0;
    for (let position = 0; position < 5; position++) {
      const byte = this.byte();
      if (position === 4) requireValid(byte <= 0x0f);
      value += (byte & 0x7f) * 2 ** (7 * position);
      if (byte < 0x80) return value;
    }
    throw new Error("Invalid WebAssembly integer");
  }

  take(length) {
    const newOffset = this.offset + length;
    requireValid(newOffset <= this.bytes.length);
    const result = this.bytes.subarray(this.offset, newOffset);
    this.offset = newOffset;
    return result;
  }

  name() {
    return decoder.decode(this.take(this.u32()));
  }

  count(maximum) {
    const count = this.u32();
    requireValid(count <= maximum);
    return count;
  }

  vector(maximum, item) {
    return Array.from({ length: this.count(maximum) }, item);
  }
}

function readType(reader) {
  requireValid(reader.byte() === 0x60); // Plain function type.
  const numericType = () => {
    const type = reader.byte();
    requireValid(NUMBER_TYPES.has(type));
    return type;
  };
  return {
    parameters: reader.vector(32, numericType),
    results: reader.vector(8, numericType),
  };
}

function isGuestSignature(types, index) {
  const type = types[index];
  return type && type.parameters.length === 1 && type.parameters[0] === I32
    && type.results.length === 1 && type.results[0] === I32;
}

function reserveLimits(reader, maximum) {
  // Only an explicit maximum for an ordinary 32-bit, unshared allocation.
  requireValid(reader.byte() === 0x01);
  const minimum = reader.u32();
  const limit = reader.u32();
  requireValid(minimum <= limit && limit <= maximum);
}

function checkModule(bytes) {
  const reader = new Reader(bytes);
  requireValid(HEADER.every((byte) => reader.byte() === byte));
  const seen = new Set();
  let types = [];
  let importedType;
  let definedTypes = [];
  let run;
  while (!reader.done()) {
    const id = reader.byte();
    const payload = new Reader(reader.take(reader.u32()));
    if (id === 0) continue; // Ignore custom metadata, subject to the total byte limit.
    requireValid(!seen.has(id));
    seen.add(id);
    switch (id) {
      case 1:
        types = payload.vector(128, () => readType(payload));
        break;
      case 2:
        if (payload.count(1)) {
          requireValid(payload.name() === "defender" && payload.name() === "notify_owner");
          requireValid(payload.byte() === 0x00); // Function import, never memory or I/O.
          importedType = payload.u32();
        }
        break;
      case 3:
        definedTypes = payload.vector(MAX_FUNCTIONS, () => payload.u32());
        break;
      case 4:
        if (payload.count(1)) {
          requireValid(payload.byte() === 0x70); // Ordinary funcref table.
          reserveLimits(payload, MAX_TABLE_ENTRIES);
        }
        break;
      case 5:
        if (payload.count(1)) reserveLimits(payload, MAX_GUEST_MEMORY_PAGES);
        break;
      case 6:
      case 9:
      case 11:
        // The engine validates globals, elements, and data segments. Limit
        // their counts before it sees the contents.
        payload.count(128);
        continue;
      case 7:
        for (const entry of payload.vector(32, () => [
          payload.name(), payload.byte(), payload.u32(),
        ])) {
          if (entry[0] !== "run") continue;
          requireValid(run === undefined && entry[1] === 0x00);
          run = entry[2];
        }
        break;
      case 10:
        for (const code of payload.vector(MAX_FUNCTIONS, () => new Reader(payload.take(payload.u32())))) {
          let locals = 0;
          const groups = code.count(MAX_LOCALS);
          for (let index = 0; index < groups; index++) {
            locals += code.u32();
            requireValid(locals <= MAX_LOCALS && NUMBER_TYPES.has(code.byte()));
          }
          // Instruction validation is delegated to the WebAssembly engine.
        }
        break;
      case 12:
        payload.count(128);
        break;
      default:
        // In particular, section 8 would run code during instantiation.
        requireValid(false);
    }
    requireValid(payload.done());
  }

  const imports = importedType === undefined ? 0 : 1;
  requireValid(!imports || isGuestSignature(types, importedType));
  requireValid(run >= imports && isGuestSignature(types, definedTypes[run - imports]));
}

const denied = Object.freeze({ status: "denied", notify: false });

/** Execute one guest invocation and return only a staged, scoped intent. */
export async function executeGuest(bytes, requestHandle) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_GUEST_BYTES ||
      !Number.isInteger(requestHandle) || requestHandle < 0 || requestHandle > 0x7fffffff) {
    return denied;
  }

  try {
    const snapshot = new Uint8Array(bytes);
    checkModule(snapshot);
    const compiled = await WebAssembly.compile(snapshot);
    let staged = false;
    let invalidCall = false;
    const instance = await WebAssembly.instantiate(compiled, {
      defender: {
        notify_owner: (handle) => {
          if (handle !== requestHandle || staged) {
            invalidCall = true;
            return 0;
          }
          staged = true;
          return 1;
        },
      },
    });

    // The guest may confirm one staged intent, or return 0 to discard it.
    // No recipient, handle, guest-controlled string, or raw result escapes.
    const result = instance.exports.run(requestHandle);
    if (invalidCall || (result !== 0 && result !== 1) || (result === 1 && !staged)) return denied;
    return { status: "ok", notify: result === 1 };
  } catch {
    return denied;
  }
}

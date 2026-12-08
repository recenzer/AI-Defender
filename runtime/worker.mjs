// Child-process entry point. Input comes only from the supervisor's private pipe.
import { executeGuest } from './guest.mjs';

const maxInput = 90 * 1024;
const fragments = [];
let consumed = 0;
try {
  for await (const chunk of process.stdin) {
    consumed += chunk.length;
    if (consumed > maxInput) throw new Error('oversize');
    fragments.push(chunk);
  }
  const request = JSON.parse(Buffer.concat(fragments).toString('utf8'));
  if (typeof request.wasm !== 'string' || Object.keys(request).length !== 2 ||
      !Object.hasOwn(request, 'requestHandle')) throw new Error('bad input');
  const wasm = Buffer.from(request.wasm, 'base64');
  if (wasm.toString('base64') !== request.wasm) throw new Error('bad encoding');
  const reply = await executeGuest(wasm, request.requestHandle);
  process.stdout.write(JSON.stringify(reply));
} catch {
  process.stdout.write('{"status":"denied","notify":false}');
}

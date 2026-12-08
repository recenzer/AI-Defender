// Bounded launcher for synthetic, explicitly authorized guest actions.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { MAX_GUEST_BYTES, MAX_GUEST_MEMORY_PAGES } from './guest.mjs';

const worker = fileURLToPath(new URL('./worker.mjs', import.meta.url));
const guest = fileURLToPath(new URL('./guest.mjs', import.meta.url));
const maxOutput = 4096;
export const MAX_ACTIVE_GUESTS = 4;
let active = 0;
const result = (status) => ({ status, notify: false });

export function runModule(bytes, requestHandle, timeoutMs = 1000) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 8 || bytes.byteLength > MAX_GUEST_BYTES ||
      !Number.isInteger(requestHandle) || requestHandle < 0 || requestHandle > 0x7fff_ffff ||
      !Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 5000) {
    return Promise.resolve(result('invalid_request'));
  }
  if (active >= MAX_ACTIVE_GUESTS) return Promise.resolve(result('busy'));

  // Do not pass environment variables such as NODE_OPTIONS or application secrets.
  const env = {};
  if (process.platform === 'win32' && process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  const payload = JSON.stringify({ wasm: Buffer.from(bytes).toString('base64'), requestHandle });
  active++;

  return new Promise((resolve) => {
    const child = spawn(process.execPath, [
      '--permission', `--allow-fs-read=${worker}`, `--allow-fs-read=${guest}`,
      '--no-warnings', '--max-old-space-size=64', `--wasm-max-mem-pages=${MAX_GUEST_MEMORY_PAGES}`,
      '--wasm-max-table-size=128', worker,
    ], { env, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });

    const chunks = [];
    let outputBytes = 0;
    let failure;
    const terminate = (status) => {
      failure ??= status;
      child.kill('SIGKILL');
    };
    const timer = setTimeout(() => terminate('deadline'), timeoutMs);
    const collect = (chunk, keep) => {
      outputBytes += chunk.length;
      if (outputBytes > maxOutput) terminate('worker_failure');
      else if (keep && !failure) chunks.push(chunk);
    };
    child.stdout.on('data', (chunk) => collect(chunk, true));
    child.stderr.on('data', (chunk) => collect(chunk, false));
    child.stdin.on('error', () => { failure ??= 'worker_failure'; });
    child.on('error', () => terminate('worker_failure'));
    child.on('close', (code) => {
      clearTimeout(timer);
      if (failure || code !== 0) return resolve(result(failure ?? 'worker_failure'));
      try {
        const reply = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (Object.keys(reply).length !== 2 || typeof reply.notify !== 'boolean') {
          return resolve(result('worker_failure'));
        }
        if (reply.status === 'ok') return resolve({ status: 'ok', notify: reply.notify });
        if (reply.status === 'denied' && !reply.notify) return resolve(result('denied'));
      } catch {
        // A terminated or misbehaving child cannot ask the caller to publish an effect.
      }
      resolve(result('worker_failure'));
    });
    child.stdin.end(payload);
  }).catch(() => result('worker_failure')).finally(() => { active--; });
}

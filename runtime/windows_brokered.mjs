import { spawn } from 'node:child_process';
import { win32 } from 'node:path';
import { performance } from 'node:perf_hooks';

const routeId = /^[a-z0-9][a-z0-9_-]{0,63}$/u;
const forbiddenRouteByte = /[^a-z0-9_-]/u;
const replyStatuses = new Set(['denied', 'busy', 'dns_failed', 'deadline', 'destination_denied',
  'connection_failed', 'redirect_denied', 'upstream_rejected', 'encoding_denied', 'response_too_large']);
const maxBody = 1024 * 1024;

function localProgram(path) {
  return typeof path === 'string' && /^[a-z]:\\/iu.test(path) && !path.includes(':', 2) &&
    path === win32.normalize(path) && win32.extname(path).toLowerCase() === '.exe';
}

function safeReply(reply) {
  if (reply?.status === 'ok' && Buffer.isBuffer(reply.body) && reply.body.length <= maxBody) {
    return { status: 'ok', bodyBase64: reply.body.toString('base64') };
  }
  return { status: replyStatuses.has(reply?.status) ? reply.status : 'unavailable' };
}

// All options are operator input. The launched program only supplies one route ID over stdout.
export function runWindowsBrokered({ launcher, executable, broker, timeoutMs, args = [] }) {
  if (process.platform !== 'win32' || !localProgram(launcher) || !localProgram(executable) ||
      !Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60000 ||
      !Array.isArray(args) || args.some((arg) => typeof arg !== 'string' || arg.includes('\0')) ||
      typeof broker?.get !== 'function') throw new Error('Invalid Windows brokered launch options');

  return new Promise((resolve) => {
    const deadline = performance.now() + timeoutMs;
    const child = spawn(launcher, ['--stdio', '--timeout-ms', String(timeoutMs), executable, ...args], {
      cwd: win32.dirname(launcher), shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
    });
    const attempt = new AbortController();
    let prefix = '';
    let launcherStatus = '';
    let request = 'none';
    let frameClosed = false;
    let stopped = false;
    let timedOut = false;
    let cleanupTimer;
    const timer = setTimeout(expire, Math.max(1, Math.ceil(deadline - performance.now())));

    function expire() {
      if (timedOut) return;
      timedOut = true;
      clearTimeout(timer);
      cancel();
      // Let the native deadline stop its Job and delete the profile first.
      cleanupTimer = setTimeout(() => child.kill(), 5500);
    }

    function canExchange() {
      if (stopped) return false;
      if (performance.now() < deadline) return true;
      expire();
      return false;
    }

    function cancel() {
      stopped = true;
      attempt.abort();
      child.stdout?.destroy();
      child.stdin?.destroy();
    }

    function respond(reply) {
      if (!canExchange()) return;
      const message = JSON.stringify(reply) + '\n';
      if (!canExchange()) return;
      request = reply.status;
      child.stdin.end(message);
    }

    child.stdin.on('error', () => cancel());
    child.stdout.on('error', () => cancel());
    child.stderr.on('error', () => { launcherStatus = null; });
    child.on('error', () => cancel());
    child.once('exit', cancel);
    child.stderr.on('data', (chunk) => {
      if (launcherStatus === null) return;
      launcherStatus = launcherStatus.length + chunk.length <= 512
        ? launcherStatus + chunk.toString('latin1') : null;
    });
    child.stdout.on('data', (chunk) => {
      if (frameClosed || !canExchange()) return;
      const newline = chunk.indexOf(10);
      const length = newline === -1 ? chunk.length : newline;
      const text = length + prefix.length <= 64 ? chunk.toString('latin1', 0, length) : null;
      const invalid = text === null || forbiddenRouteByte.test(text);
      if (invalid || newline !== -1) {
        frameClosed = true;
        child.stdout.destroy();
      }
      if (invalid) {
        respond({ status: 'denied' });
      } else {
        prefix += text;
        if (newline === -1) return;
        if (!routeId.test(prefix)) {
          respond({ status: 'denied' });
          return;
        }
        Promise.resolve().then(() => {
          if (!canExchange()) return;
          request = 'pending';
          return broker.get({ route: prefix }, attempt.signal);
        })
          .then((reply) => canExchange() && safeReply(reply))
          .then(respond, () => respond({ status: 'unavailable' }));
      }
    });
    child.once('close', (code) => {
      clearTimeout(timer);
      clearTimeout(cleanupTimer);
      cancel();
      if (timedOut || (code === 1 && launcherStatus?.trim() === '{"status":"timeout"}')) {
        resolve({ status: 'timeout', request });
        return;
      }
      let result;
      try { result = JSON.parse(launcherStatus); } catch { /* a partial or missing status is a launch failure */ }
      const exitCode = result?.exitCode;
      if (code === 0 && result?.status === 'exited' && Number.isInteger(exitCode) &&
          exitCode >= 0 && exitCode <= 0xffffffff) resolve({ status: 'exited', exitCode, request });
      else resolve({ status: 'unavailable', request });
    });
  });
}

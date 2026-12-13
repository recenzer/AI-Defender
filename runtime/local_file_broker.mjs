import { readRegular } from './release_manifest.mjs';

const routeId = /^[a-z0-9][a-z0-9_-]{0,63}$/u;
const maxFile = 128 * 1024;
const maxTotal = 1024 * 1024;

// Only the operator's prepared bytes enter the broker. Requests never open files.
export function loadLocalFileBroker(file) {
  const chunks = [];
  readRegular(file, 2 * 1024 * 1024, (chunk) => chunks.push(Buffer.from(chunk)));
  const raw = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)).trim();
  const snapshot = JSON.parse(raw);
  if (JSON.stringify(snapshot) !== raw || snapshot?.version !== 1 || Object.keys(snapshot).length !== 2 ||
      !Array.isArray(snapshot.files) || !snapshot.files.length || snapshot.files.length > 32) {
    throw new Error('Invalid prepared file snapshot');
  }
  const routes = new Map();
  let total = 0;
  for (const entry of snapshot.files) {
    if (!entry || Object.keys(entry).length !== 2 || typeof entry.route !== 'string' ||
        !routeId.test(entry.route) || routes.has(entry.route) || typeof entry.bodyBase64 !== 'string' ||
        entry.bodyBase64.length > Math.ceil(maxFile / 3) * 4) {
      throw new Error('Invalid prepared file route');
    }
    const body = Buffer.from(entry.bodyBase64, 'base64');
    total += body.length;
    if (body.toString('base64') !== entry.bodyBase64 || body.length > maxFile || total > maxTotal) {
      throw new Error('Invalid prepared file bytes');
    }
    routes.set(entry.route, body);
  }
  return {
    get(request, signal) {
      if (signal?.aborted || request === null || typeof request !== 'object' ||
          !Object.hasOwn(request, 'route') || Object.keys(request).length !== 1 || !routes.has(request.route)) {
        return { status: 'denied' };
      }
      return { status: 'ok', body: Buffer.from(routes.get(request.route)) };
    },
  };
}

// Offline byte-integrity gate. A trusted operator pins the release scope and key.
import { createHash, sign, verify } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, mkdtempSync, opendirSync, openSync,
         readSync, rmdirSync, unlinkSync, writeSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';

const domain = 'aidefender.release.v1';
const maxEntries = 10_000;
const maxFile = 64 * 1024 * 1024;
const maxTotal = 256 * 1024 * 1024;
const maxPayload = 5 * 1024 * 1024;
const validScope = /^[a-z0-9][a-z0-9._-]{0,95}$/u;
const validComponent = /^[A-Za-z0-9._@+-][A-Za-z0-9 ._@+-]{0,119}$/u;
const windowsDevice = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/iu;

function portable(component) {
  return validComponent.test(component) && component !== '.' && component !== '..' &&
    !/[. ]$/u.test(component) && !windowsDevice.test(component.split('.')[0].trimEnd());
}

function isRevision(revision) {
  return Number.isSafeInteger(revision) && revision > 0;
}

export function readRegular(file, maxBytes, consume) {
  const before = lstatSync(file, { bigint: true });
  if (!before.isFile() || before.nlink !== 1n || (before.mode & 0o6000n) !== 0n || before.size > BigInt(maxBytes)) {
    throw new Error('Unsupported or oversized file');
  }
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const same = (value) => value.isFile() && value.nlink === 1n && value.dev === before.dev &&
      value.ino === before.ino && value.size === before.size && value.mtimeNs === before.mtimeNs &&
      value.ctimeNs === before.ctimeNs;
    if (!same(fstatSync(fd, { bigint: true }))) throw new Error('File changed');

    const buf = Buffer.allocUnsafe(64 * 1024);
    let total = 0;
    for (let count; (count = readSync(fd, buf)) > 0;) {
      total += count;
      if (total > maxBytes || BigInt(total) > before.size) throw new Error('File grew');
      consume(buf.subarray(0, count));
    }
    if (BigInt(total) !== before.size || !same(fstatSync(fd, { bigint: true }))) throw new Error('File changed');
    return total;
  } finally {
    closeSync(fd);
  }
}

function listFiles(root, capture) {
  root = resolve(root);
  if (!lstatSync(root).isDirectory()) throw new Error('Invalid artifact root');
  const files = [];
  const remaining = [''];
  const visited = new Set();
  let total = 0;
  while (remaining.length) {
    const subdir = remaining.pop();
    const directory = opendirSync(join(root, subdir));
    try {
      for (let entry; (entry = directory.readSync());) {
        const path = subdir ? `${subdir}/${entry.name}` : entry.name;
        if (visited.size >= maxEntries || path.length > 480 || !portable(entry.name) ||
            visited.has(path.toLowerCase())) throw new Error('Unsupported filesystem inventory');
        visited.add(path.toLowerCase());
        const absolute = join(root, ...path.split('/'));
        const metadata = lstatSync(absolute);
        if (metadata.isDirectory()) {
          remaining.push(path);
          if (capture) {
            const target = join(capture.root, ...path.split('/'));
            mkdirSync(target, { mode: 0o700 });
            capture.directories.push(target);
          }
        } else if (metadata.isFile()) {
          const hash = createHash('sha256');
          const target = capture ? join(capture.root, ...path.split('/')) : null;
          const output = target ? openSync(target, 'wx', 0o600) : null;
          if (target) capture.files.push(target);
          let size;
          try {
            size = readRegular(absolute, Math.min(maxFile, maxTotal - total), (chunk) => {
              hash.update(chunk);
              if (output !== null) {
                for (let offset = 0; offset < chunk.length;) {
                  const written = writeSync(output, chunk, offset, chunk.length - offset);
                  if (written === 0) throw new Error('Empty copy write');
                  offset += written;
                }
              }
            });
          } finally {
            if (output !== null) closeSync(output);
          }
          total += size;
          files.push({ path, size, sha256: hash.digest('hex') });
        } else {
          throw new Error('Unsupported filesystem entry');
        }
      }
    } finally {
      directory.closeSync();
    }
  }
  if (!files.length) throw new Error('An empty release is not supported');
  return files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}

// Inspect the captured bytes in an operator-owned temporary directory; never
// sign a caller-owned tree merely because its hashes match again after a check.
export function withArtifactSnapshot(source, work) {
  const root = mkdtempSync(join(tmpdir(), 'aidefender-promotion-'));
  const capture = { root, directories: [root], files: [] };
  try {
    listFiles(source, capture);
    return work(root);
  } finally {
    for (const path of capture.files) unlinkSync(path);
    for (const directory of capture.directories.reverse()) rmdirSync(directory);
  }
}

function bytesOf(manifest) {
  return Buffer.from(JSON.stringify(manifest), 'utf8');
}

export function artifactDigest(root) {
  return createHash('sha256').update(bytesOf({ domain, files: listFiles(root) })).digest('hex');
}

function b64(value, maxLength) {
  if (typeof value !== 'string' || value.length > Math.ceil(maxLength / 3) * 4) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length <= maxLength && decoded.toString('base64') === value ? decoded : null;
}

export function createRelease(root, scope, revision, privateKey) {
  if (typeof scope !== 'string' || !validScope.test(scope) || !isRevision(revision) ||
      privateKey?.type !== 'private' || privateKey?.asymmetricKeyType !== 'ed25519') {
    throw new Error('Invalid signing parameters');
  }
  const payload = bytesOf({ domain, scope, revision, files: listFiles(root) });
  if (payload.length > maxPayload) throw new Error('Manifest too large');
  return { payload: payload.toString('base64'), signature: sign(null, payload, privateKey).toString('base64') };
}

function verifyManifest(root, envelope, scope, revision, publicKey) {
  const reject = (reason) => ({ verified: false, reason });
  if (typeof scope !== 'string' || !validScope.test(scope) || !isRevision(revision) ||
      publicKey?.type !== 'public' || publicKey?.asymmetricKeyType !== 'ed25519') return reject('policy_invalid');
  if (!envelope || typeof envelope !== 'object' || Object.keys(envelope).length !== 2) {
    return reject('envelope_invalid');
  }
  const payload = b64(envelope.payload, maxPayload);
  const signature = b64(envelope.signature, 64);
  if (!payload || !signature || signature.length !== 64 || !verify(null, payload, publicKey, signature)) {
    return reject('signature_invalid');
  }

  let claimed;
  try {
    claimed = JSON.parse(payload.toString('utf8'));
  } catch {
    return reject('envelope_invalid');
  }
  if (claimed?.domain !== domain || claimed.scope !== scope || claimed.revision !== revision) {
    return reject('scope_or_revision_mismatch');
  }

  // Signed path names are compared to an independently enumerated local tree.
  // Never open a path taken from untrusted manifest contents.
  try {
    const actual = { domain, scope, revision, files: listFiles(root) };
    if (!payload.equals(bytesOf(actual))) return reject('contents_mismatch');
    return { verified: true, files: actual.files,
      identity: Object.freeze({ scope, revision, digest: createHash('sha256').update(payload).digest('hex') }) };
  } catch {
    return reject('contents_unavailable');
  }
}

export function verifyRelease(root, envelope, scope, revision, publicKey) {
  const result = verifyManifest(root, envelope, scope, revision, publicKey);
  return result.verified ? { verified: true, files: result.files.length } : result;
}

export function verifyReleaseIdentity(root, envelope, scope, revision, publicKey) {
  const result = verifyManifest(root, envelope, scope, revision, publicKey);
  return result.verified ? { verified: true, files: result.files.length, identity: result.identity } : result;
}

export function loadVerifiedReleaseModule(root, envelope, policy, modulePath) {
  if (!policy || !envelope || typeof modulePath !== 'string' || modulePath.length > 480 ||
      !modulePath.endsWith('.wasm')) return null;
  const parts = modulePath.split('/');
  if (!parts.every(portable)) return null;
  const checked = verifyManifest(root, envelope, policy.scope, policy.revision, policy.key);
  if (!checked.verified) return null;
  const expected = checked.files.find(({ path }) => path === modulePath);
  if (!expected || expected.size > 64 * 1024) return null;

  try {
    const chunks = [];
    const hash = createHash('sha256');
    const size = readRegular(join(root, ...parts), expected.size, (chunk) => {
      hash.update(chunk);
      chunks.push(Buffer.from(chunk));
    });
    if (size === expected.size && hash.digest('hex') === expected.sha256) {
      return { bytes: Buffer.concat(chunks), identity: checked.identity };
    }
  } catch {
    // The artifact may have changed after the tree check. Do not pass it to the runtime.
  }
  return null;
}

export function loadVerifiedModule(root, envelope, policy, modulePath) {
  return loadVerifiedReleaseModule(root, envelope, policy, modulePath)?.bytes ?? null;
}

export function artifactContains(root, path) {
  const base = resolve(root).toLowerCase();
  const file = resolve(path).toLowerCase();
  return base === file || file.startsWith(base.endsWith(sep) ? base : base + sep);
}

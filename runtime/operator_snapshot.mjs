// Stage only the exact verified inputs which the trusted gate is going to read.
import { createPublicKey } from 'node:crypto';
import { lstatSync, mkdirSync, mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { artifactDigest, readRegular } from './release_manifest.mjs';
import { isSnapshotKind, MAX_SNAPSHOT_BYTES, observationsFresh, sha256, validChallenge, verifyObservation }
  from './snapshot_attestation.mjs';
const part = /^[A-Za-z0-9._-]{1,120}$/u;
const devices = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/iu;
const decode = new TextDecoder('utf-8', { fatal: true });

export function readBytes(path, limit) {
  const chunks = [];
  readRegular(path, limit, (chunk) => chunks.push(Buffer.from(chunk)));
  return Buffer.concat(chunks);
}

function parse(bytes) { return JSON.parse(decode.decode(bytes)); }

function split(path) {
  if (typeof path !== 'string' || path.length > 400) throw new Error('Invalid input location');
  const parts = path.split('/');
  if (parts.some((name) => !part.test(name) || name.endsWith('.') || devices.test(name.split('.')[0]))) {
    throw new Error('Invalid input location');
  }
  return parts;
}

function file(root, relative) {
  const parts = split(relative);
  for (const [index, name] of parts.entries()) {
    root = join(root, name);
    const meta = lstatSync(root);
    if (index < parts.length - 1 ? !meta.isDirectory() : !meta.isFile()) throw new Error('Expected regular input');
  }
  return root;
}

function keyFrom(path) {
  const pem = decode.decode(readBytes(path, 16 * 1024));
  if (!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?$/u.test(pem)) {
    throw new Error('A collector public key is required');
  }
  return createPublicKey(pem);
}

function stageWrite(stage, relative, contents) {
  const parts = split(relative);
  let directory = stage.root;
  for (const part of parts.slice(0, -1)) {
    directory = join(directory, part);
    if (!stage.directories.has(directory)) {
      mkdirSync(directory, { mode: 0o700 });
      stage.directories.add(directory);
    }
  }
  const target = join(directory, parts.at(-1));
  writeFileSync(target, contents, { flag: 'wx', mode: 0o600 });
  stage.files.push(target);
  return target;
}

export function withAttestedEvidence(snapshot, evidence, planPath, controlPath, scope, revision, work) {
  const bytes = readBytes(planPath, MAX_SNAPSHOT_BYTES);
  const plan = parse(bytes);
  const control = parse(readBytes(controlPath, 32 * 1024));
  if (control?.version !== 1 || Object.keys(control).length !== 3 || !Array.isArray(control.snapshots) ||
      !Array.isArray(plan?.checks) || !plan.checks.length || plan.checks.length > 12) throw new Error('Invalid trust plan');
  const context = parse(readBytes(file(evidence, control.challenge), 4096));
  if (!validChallenge(context) || !observationsFresh(context, []) || context.scope !== scope ||
      context.revision !== revision || context.plan !== sha256(bytes) || context.artifact !== artifactDigest(snapshot)) {
    throw new Error('Challenge does not match the candidate and plan');
  }
  const required = plan.checks.filter(({ kind }) => isSnapshotKind(kind));
  const byId = new Map(control.snapshots.map((rule) => {
    if (Object.keys(rule).length !== 4 || !['check', 'target', 'key', 'envelope'].every((name) => Object.hasOwn(rule, name))) {
      throw new Error('Invalid collector policy');
    }
    return [rule.check, rule];
  }));
  if (!required.length || required.length !== byId.size || byId.size !== control.snapshots.length ||
      !required.every(({ id }) => byId.has(id))) throw new Error('All snapshot checks require a collector');

  const root = mkdtempSync(join(tmpdir(), 'aidefender-evidence-'));
  const stage = { root, directories: new Set([root]), files: [] };
  const observed = [];
  const keyHashes = new Set();
  try {
    const stagedPlan = stageWrite(stage, '_release-plan.json', bytes);
    for (const check of plan.checks) {
      const { id, kind } = check;
      if (isSnapshotKind(kind)) {
        const rule = byId.get(id);
        const key = keyFrom(file(evidence, rule.key));
        const rawEnvelope = readBytes(file(evidence, rule.envelope), 3 * 1024 * 1024);
        const envelope = parse(rawEnvelope);
        const payload = verifyObservation(context, id, kind, rule.target, envelope, key);
        keyHashes.add(sha256(key.export({ type: 'spki', format: 'der' })));
        observed.push(envelope.observed);
        stageWrite(stage, check.file, payload);
      } else if (kind === 'policy' || kind === 'advisories') {
        const input = kind === 'policy' ? check.before : check.file;
        stageWrite(stage, input, readBytes(file(evidence, input), MAX_SNAPSHOT_BYTES));
      }
    }
    return work(root, stagedPlan, {
      fresh: () => observationsFresh(context, observed),
      distinct: (key) => !keyHashes.has(sha256(key.export({ type: 'spki', format: 'der' }))),
    });
  } finally {
    for (const path of stage.files) unlinkSync(path);
    for (const directory of [...stage.directories].reverse()) rmdirSync(directory);
  }
}

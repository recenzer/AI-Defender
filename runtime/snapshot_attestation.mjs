// Application-specific signed observations, bound to a release and a verifier challenge.
import { createHash, randomBytes, sign, verify } from 'node:crypto';

const domain = 'aidefender.observation.v1';
const maxChallengeAge = 300;
const maxObservationAge = 120;
export const MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024;
const kindNames = new Set(['http', 'kubernetes', 'terraform', 'ssh', 'ssh-contexts', 'windows', 'php', 'container']);
const label = /^[a-z0-9][a-z0-9._-]{0,95}$/u;
const digest = /^[a-f0-9]{64}$/u;
const contextFields = ['version', 'scope', 'revision', 'artifact', 'plan', 'nonce', 'issued'];

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
export const nowSeconds = () => Math.floor(Date.now() / 1000);
export const isSnapshotKind = (kind) => kindNames.has(kind);

function exact(value, names) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === names.length && names.every((name) => Object.hasOwn(value, name));
}

const isMatch = (value, grammar) => typeof value === 'string' && grammar.test(value);
const isPositive = (value) => Number.isSafeInteger(value) && value >= 1;

function b64(value, maxLength) {
  if (typeof value !== 'string' || value.length > Math.ceil(maxLength / 3) * 4) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length <= maxLength && decoded.toString('base64') === value ? decoded : null;
}

export function validChallenge(context) {
  return exact(context, contextFields) && context.version === 1 && isMatch(context.scope, label) &&
    isPositive(context.revision) && isMatch(context.artifact, digest) && isMatch(context.plan, digest) &&
    b64(context.nonce, 24)?.length === 24 && isPositive(context.issued);
}

export function createChallenge(scope, revision, artifact, plan, now = nowSeconds()) {
  const context = { version: 1, scope, revision, artifact, plan, nonce: randomBytes(24).toString('base64'), issued: now };
  if (!validChallenge(context)) throw new Error('Invalid challenge');
  return context;
}

export function observationsFresh(context, observed, now = nowSeconds()) {
  return isPositive(now) && context.issued <= now && now - context.issued < maxChallengeAge &&
    observed.every((time) => isPositive(time) && context.issued <= time && time <= now && now - time < maxObservationAge);
}

export function validObservationDescriptor(check, kind, target) {
  return isMatch(check, label) && kindNames.has(kind) && isMatch(target, label);
}

function material(context, check, kind, target, time, body) {
  return Buffer.from(JSON.stringify([domain, ...contextFields.map((field) => context[field]),
    check, kind, target, time, sha256(body)]), 'utf8');
}

export function signObservation(context, check, kind, target, body, key, time = nowSeconds()) {
  if (!validChallenge(context) || !validObservationDescriptor(check, kind, target) ||
      !(body instanceof Uint8Array) || !body.byteLength || body.byteLength > MAX_SNAPSHOT_BYTES ||
      key?.type !== 'private' || key.asymmetricKeyType !== 'ed25519' ||
      !observationsFresh(context, [time], time)) throw new Error('Invalid observation');
  const stable = Buffer.from(body);
  return { observed: time, contents: stable.toString('base64'),
           signature: sign(null, material(context, check, kind, target, time, stable), key).toString('base64') };
}

export function verifyObservation(context, check, kind, target, envelope, key, now = nowSeconds()) {
  if (!validChallenge(context) || !validObservationDescriptor(check, kind, target) ||
      !exact(envelope, ['observed', 'contents', 'signature']) || !observationsFresh(context, [envelope.observed], now) ||
      key?.type !== 'public' || key.asymmetricKeyType !== 'ed25519') throw new Error('Invalid observation');
  const contents = b64(envelope.contents, MAX_SNAPSHOT_BYTES);
  const signature = b64(envelope.signature, 64);
  if (!contents?.length || signature?.length !== 64 ||
      !verify(null, material(context, check, kind, target, envelope.observed, contents), key, signature)) {
    throw new Error('Observation signature did not verify');
  }
  return contents;
}

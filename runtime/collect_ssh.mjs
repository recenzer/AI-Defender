import { spawnSync } from 'node:child_process';
import { lstatSync, realpathSync } from 'node:fs';
import { isIP } from 'node:net';
import { dirname, isAbsolute, normalize } from 'node:path';
import { readBytes } from './operator_snapshot.mjs';
import { nowSeconds, observationsFresh, sha256, signObservation, validChallenge, validObservationDescriptor }
  from './snapshot_attestation.mjs';

const id = /^[a-z0-9][a-z0-9._-]{0,95}$/u;
const userName = /^[A-Za-z0-9_][A-Za-z0-9_.@$-]*(?:\\[A-Za-z0-9_][A-Za-z0-9_.@$-]*)?$/u;
const dnsLabel = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/u;
const basic = ['id', 'user', 'host', 'addr', 'laddr', 'lport'];
const decode = new TextDecoder('utf-8', { fatal: true });
const windows = process.platform === 'win32';
const localPlatform = windows ? 'windows' : 'unix';
const maxBytes = 1024 * 1024;
const commonFields = ['passwordauthentication', 'permitemptypasswords', 'authenticationmethods', 'disableforwarding',
  'gatewayports', 'allowtcpforwarding', 'permitlisten', 'kexalgorithms', 'ciphers', 'macs', 'hostkeyalgorithms',
  'pubkeyacceptedalgorithms', 'loglevel'];
const acquireFields = new Set(windows ? commonFields : [...commonFields,
  'permitrootlogin', 'strictmodes', 'permituserenvironment', 'kbdinteractiveauthentication',
  'x11forwarding', 'x11uselocalhost']);
const aliases = new Map([['pubkeyacceptedkeytypes', 'pubkeyacceptedalgorithms'],
  ['challengeresponseauthentication', 'kbdinteractiveauthentication']]);

const identifier = (candidate) => typeof candidate === 'string' && id.test(candidate);
const address = (candidate) => typeof candidate === 'string' && candidate.length <= 45 &&
  !candidate.includes('%') && isIP(candidate) !== 0;

function clientHost(candidate) {
  return typeof candidate === 'string' && candidate.length <= 253 && (address(candidate) ||
    candidate.replace(/\.$/u, '').split('.').every((part) => dnsLabel.test(part)));
}

function connection(row, platform) {
  const keys = row && typeof row === 'object' && !Array.isArray(row) ? Object.keys(row) : [];
  const hasDomain = keys.includes('rdomain');
  if (keys.length !== basic.length + Number(hasDomain) || !basic.every((name) => keys.includes(name)) ||
      !identifier(row.id) || typeof row.user !== 'string' || row.user.length > 128 || !userName.test(row.user) ||
      !clientHost(row.host) || !address(row.addr) || !address(row.laddr) || !Number.isInteger(row.lport) ||
      row.lport < 1 || row.lport > 65535 || (hasDomain && (platform !== 'unix' || !identifier(row.rdomain)))) {
    throw new Error('Invalid SSH connection context');
  }
  const digest = sha256(Buffer.from(JSON.stringify([row.user, row.host, row.addr, row.laddr, row.lport,
    row.rdomain ?? null])));
  const args = ['user', 'host', 'addr', 'laddr', 'lport', ...(hasDomain ? ['rdomain'] : [])]
    .map((name) => `${name}=${row[name]}`).join(',');
  return { id: row.id, digest, args };
}

function requestedContexts(planBytes, checkId) {
  const plan = JSON.parse(decode.decode(planBytes));
  if (plan?.version !== 1 || !Array.isArray(plan.checks) || !plan.checks.length || plan.checks.length > 12 ||
      !identifier(checkId)) throw new Error('Invalid SSH collector plan');
  const matches = plan.checks.filter((entry) => entry?.id === checkId);
  const [check] = matches;
  if (matches.length !== 1 || check.kind !== 'ssh-contexts' || check.platform !== localPlatform ||
      !Array.isArray(check.contexts) || !check.contexts.length || check.contexts.length > 8) {
    throw new Error('No matching SSH context check for this platform');
  }
  const contexts = check.contexts.map((row) => connection(row, check.platform));
  if (new Set(contexts.map((row) => row.id)).size !== contexts.length ||
      new Set(contexts.map((row) => row.digest)).size !== contexts.length) throw new Error('Repeated SSH context');
  return contexts;
}

function project(raw) {
  const lines = decode.decode(raw).split(/\r?\n/u);
  if (!raw.length || lines.length > 4096) throw new Error('Invalid SSH effective settings');
  const values = new Map();
  for (const line of lines) {
    const rawName = /^[a-z][a-z0-9]*(?=[ \t]|$)/iu.exec(line)?.[0].toLowerCase();
    const name = aliases.get(rawName) ?? rawName;
    if (!acquireFields.has(name)) continue;
    const value = line.slice(rawName.length).trim();
    if (!value || line.length > 8192 || /[\u0000-\u0008\u000a-\u001f\u007f]/u.test(line) || values.has(name)) {
      throw new Error('Ambiguous SSH effective settings');
    }
    values.set(name, value);
  }
  if (!values.has('loglevel')) throw new Error('OpenSSH did not report LogLevel');
  return [...values].map(([key, value]) => `${key} ${value}\n`).join('');
}

function trustedPath(raw) {
  if (typeof raw !== 'string' || !isAbsolute(raw) || normalize(raw) !== raw ||
      (windows && !/^[a-z]:\\/iu.test(raw))) throw new Error('Expected an absolute local path');
  return raw;
}

export function collectSshContexts(binary, config, planBytes, check, run = spawnSync) {
  const contexts = requestedContexts(planBytes, check);
  const executable = realpathSync(trustedPath(binary));
  if (!lstatSync(executable).isFile()) throw new Error('Invalid OpenSSH executable');
  trustedPath(config);
  const configDigest = sha256(readBytes(config, maxBytes));
  const rows = [];
  for (const { id, digest, args } of contexts) {
    const result = run(executable, ['-e', '-T', '-f', config, '-C', args], {
      cwd: dirname(config), stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
      timeout: 2500, maxBuffer: maxBytes,
    });
    if (result.error || result.status !== 0 || result.stderr.length) throw new Error('OpenSSH test mode failed');
    const settings = project(result.stdout);
    rows.push({ id, digest, settings });
  }
  if (sha256(readBytes(config, maxBytes)) !== configDigest) throw new Error('OpenSSH configuration changed');
  return { version: 1, platform: localPlatform, contexts: rows };
}

export function signSshContexts({ context, check, target, key, binary, config, planBytes }, now = nowSeconds) {
  const started = now();
  const kind = 'ssh-contexts';
  if (!validChallenge(context) || !observationsFresh(context, [], started) || context.plan !== sha256(planBytes) ||
      !validObservationDescriptor(check, kind, target) || key?.type !== 'private' ||
      key.asymmetricKeyType !== 'ed25519') throw new Error('Invalid SSH context observation request');
  const snapshot = collectSshContexts(binary, config, planBytes, check);
  if (!observationsFresh(context, [started], now())) throw new Error('SSH context observation expired');
  return signObservation(context, check, kind, target, Buffer.from(JSON.stringify(snapshot)), key, started);
}

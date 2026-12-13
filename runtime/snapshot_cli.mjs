// Request/challenge, offline signing, and live acquisition commands.
import { createPrivateKey } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { collectHttpSnapshot, signHttpSnapshot } from './collect_http.mjs';
import { collectSshContexts, signSshContexts } from './collect_ssh.mjs';
import { collectWindowsSnapshot, signWindowsSnapshot } from './collect_windows.mjs';
import { createEgressObserver, pinnedObserve } from './egress.mjs';
import { readEgressPolicy } from './egress_policy.mjs';
import { artifactContains, artifactDigest } from './release_manifest.mjs';
import { readBytes } from './operator_snapshot.mjs';
import { createChallenge, MAX_SNAPSHOT_BYTES, nowSeconds, observationsFresh, sha256,
         signObservation } from './snapshot_attestation.mjs';

const decode = new TextDecoder('utf-8', { fatal: true });
const integer = /^[1-9][0-9]{0,15}$/u;

function withCollectorKey(path, work) {
  const pem = readBytes(path, 16 * 1024);
  try { return work(createPrivateKey(pem)); } finally { pem.fill(0); }
}

function httpSettings(routes, requestedPolicy, site = false) {
  const options = site ? {
    transport: (destination, signal) => pinnedObserve(destination, signal, { includeTransport: true }),
  } : {};
  return { observer: createEgressObserver(readEgressPolicy(routes), options),
    policy: JSON.parse(decode.decode(readBytes(requestedPolicy, 16 * 1024))) };
}

function main([verb, ...args]) {
  if (verb === 'prepare' && args.length === 4) {
    const [directory, planFile, scope, release] = args;
    if (!integer.test(release)) throw new Error('Invalid release number');
    const root = realpathSync(directory);
    const plan = realpathSync(planFile);
    if (artifactContains(root, plan)) throw new Error('Plan must be separate');
    return createChallenge(scope, Number(release), artifactDigest(directory), sha256(readBytes(plan, MAX_SNAPSHOT_BYTES)));
  }
  if (verb === 'sign' && args.length === 7) {
    const [challengeFile, check, kind, target, snapshotFile, privateKey, captured] = args;
    if (!integer.test(captured)) throw new Error('A capture time is required');
    const context = JSON.parse(decode.decode(readBytes(challengeFile, 4096)));
    const time = Number(captured);
    if (!observationsFresh(context, [time], nowSeconds())) throw new Error('Not recent');
    return withCollectorKey(privateKey, (key) =>
      signObservation(context, check, kind, target, readBytes(snapshotFile, MAX_SNAPSHOT_BYTES), key, time));
  }
  if (verb === 'read-windows' && args.length === 0) return collectWindowsSnapshot();
  if (verb === 'collect-windows' && args.length === 4) {
    const [challengeFile, check, target, privateKey] = args;
    const context = JSON.parse(decode.decode(readBytes(challengeFile, 4096)));
    return withCollectorKey(privateKey, (key) => signWindowsSnapshot({ context, check, target, key }));
  }
  if (verb === 'read-site' && args.length === 2) {
    const { observer, policy } = httpSettings(...args, true);
    return collectHttpSnapshot(observer, policy, { site: true });
  }
  if (['read-http', 'read-http-extended'].includes(verb) && args.length === 2) {
    const { observer, policy } = httpSettings(...args);
    return collectHttpSnapshot(observer, policy, { includePresence: verb === 'read-http-extended' });
  }
  if (verb === 'collect-http' && args.length === 6) {
    const [challengeFile, check, target, routes, requestedPolicy, privateKey] = args;
    const context = JSON.parse(decode.decode(readBytes(challengeFile, 4096)));
    const settings = httpSettings(routes, requestedPolicy);
    return withCollectorKey(privateKey, (key) => signHttpSnapshot({ context, check, target, key, ...settings }));
  }
  if (verb === 'read-ssh-contexts' && args.length === 4) {
    const [binary, config, plan, check] = args;
    return collectSshContexts(binary, config, readBytes(plan, MAX_SNAPSHOT_BYTES), check);
  }
  if (verb === 'collect-ssh-contexts' && args.length === 7) {
    const [challengeFile, check, target, binary, config, plan, privateKey] = args;
    const context = JSON.parse(decode.decode(readBytes(challengeFile, 4096)));
    const planBytes = readBytes(plan, MAX_SNAPSHOT_BYTES);
    return withCollectorKey(privateKey, (key) => signSshContexts({ context, check, target, key, binary, config,
      planBytes }));
  }
  throw new Error('Invalid arguments');
}

try {
  process.stdout.write(JSON.stringify(await main(process.argv.slice(2))) + '\n');
} catch {
  process.stderr.write('AI-Defender: snapshot attestation could not be produced.\n');
  process.exitCode = 2;
}

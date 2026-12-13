// Operator entry: sign only a private snapshot that passed the local promotion plan.
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { lstatSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import { artifactContains, createRelease, readRegular, verifyRelease, withArtifactSnapshot } from './release_manifest.mjs';
import { withAttestedEvidence } from './operator_snapshot.mjs';

const runner = fileURLToPath(new URL('./promotion_runner.py', import.meta.url));

function readKey(path) {
  const chunks = [];
  readRegular(path, 16 * 1024, (chunk) => chunks.push(Buffer.from(chunk)));
  const raw = Buffer.concat(chunks);
  try { return createPrivateKey(raw); } finally {
    raw.fill(0);
    for (const chunk of chunks) chunk.fill(0);
  }
}

function separate(root, evidence, python, plan, key) {
  return !artifactContains(root, evidence) && !artifactContains(evidence, root) &&
    !artifactContains(root, python) && !artifactContains(root, runner) &&
    artifactContains(evidence, plan) && !artifactContains(root, key) && !artifactContains(evidence, key);
}

function maySign(python, snapshot, evidence, plan, scope, revision, npmCache) {
  const env = {};
  if (process.platform === 'win32' && process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  const check = spawnSync(python, [
    '-I', '-B', runner, '--artifact', snapshot, '--evidence', evidence, '--plan', plan,
    '--scope', scope, '--revision', String(revision),
    ...(npmCache ? ['--npm-cache', npmCache] : []),
  ], { env, cwd: dirname(runner), encoding: 'utf8', windowsHide: true,
       stdio: ['ignore', 'pipe', 'pipe'], timeout: npmCache ? 115_000 : 45_000, maxBuffer: 128 * 1024 });
  let report;
  try { report = JSON.parse(check.stdout); } catch { return 2; }
  const status = check.error ? 2 : check.status;
  if (report.scope !== scope || report.revision !== revision || !Array.isArray(report.checks) || !report.checks.length) return 2;
  if (status === 0 && report.status === 'passed' && report.checks.every(({ status }) => status === 'passed')) return 0;
  if ((status === 1 && report.status === 'blocked') || (status === 2 && report.status === 'incomplete')) {
    process.stderr.write(JSON.stringify(report) + '\n');
    return status;
  }
  return 2;
}

function main([pythonPath, artifact, evidencePath, planPath, scope, revisionText, privateKeyPath, ...extra]) {
  const options = new Map();
  for (let i = 0; i < extra.length; i += 2) {
    const [option, path] = [extra[i], extra[i + 1]];
    if (!['--attested', '--npm-cache'].includes(option) || !path || options.has(option)) return 2;
    options.set(option, path);
  }
  if (!pythonPath || !isAbsolute(pythonPath) || !artifact || !evidencePath || !planPath ||
      !scope || !/^[1-9][0-9]{0,15}$/u.test(revisionText ?? '') || !privateKeyPath) return 2;
  const python = realpathSync(pythonPath);
  const root = realpathSync(artifact);
  const evidence = realpathSync(evidencePath);
  const plan = realpathSync(planPath);
  const key = realpathSync(privateKeyPath);
  const revision = Number(revisionText);
  if (!separate(root, evidence, python, plan, key) || !Number.isSafeInteger(revision) ||
      lstatSync(artifact).isSymbolicLink() || lstatSync(planPath).isSymbolicLink() ||
      lstatSync(privateKeyPath).isSymbolicLink()) return 2;
  const controlPath = options.get('--attested');
  const control = controlPath ? realpathSync(controlPath) : null;
  if (control && (!artifactContains(evidence, control) || lstatSync(controlPath).isSymbolicLink())) return 2;
  const cachePath = options.get('--npm-cache');
  const npmCache = cachePath ? realpathSync(cachePath) : null;
  if (npmCache && (!isAbsolute(cachePath) || !lstatSync(cachePath).isDirectory() ||
      artifactContains(root, npmCache) || artifactContains(npmCache, root))) return 2;

  const approval = withArtifactSnapshot(root, (snapshot) => {
    const assess = (inputs, verifiedPlan, observations) => {
      const status = maySign(python, snapshot, inputs, verifiedPlan, scope, revision, npmCache);
      if (status !== 0) return status;
      if (observations && !observations.fresh()) return 2;
      const signingKey = readKey(key);
      const publicKey = createPublicKey(signingKey);
      if (observations && !observations.distinct(publicKey)) return 2;
      const envelope = createRelease(snapshot, scope, revision, signingKey);
      return { envelope, publicKey, observations };
    };
    return control ? withAttestedEvidence(snapshot, evidence, plan, control, scope, revision, assess)
      : assess(evidence, plan, null);
  });
  if (typeof approval === 'number') return approval;
  const { envelope, publicKey, observations } = approval;
  // Both snapshot scopes must clean up before any signed approval leaves the process.
  if (!verifyRelease(root, envelope, scope, revision, publicKey).verified ||
      (observations && !observations.fresh())) return 2;
  process.stdout.write(JSON.stringify(envelope) + '\n');
  return 0;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch {
  process.exitCode = 2;
}
if (process.exitCode === 2) process.stderr.write('AI-Defender: release assessment could not authorize signing.\n');

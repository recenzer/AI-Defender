import { createPrivateKey, createPublicKey } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { artifactContains, createRelease, readRegular, verifyRelease, verifyReleaseIdentity } from './release_manifest.mjs';
import { isAcceptedRelease, ReleaseLedger, releaseStatePath } from './release_ledger.mjs';

function collect(path, limit) {
  const chunks = [];
  readRegular(path, limit, (chunk) => chunks.push(Buffer.from(chunk)));
  return Buffer.concat(chunks);
}

async function main([command, directory, scope, revisionText, keyPath, manifestPath, statePath, ...extra]) {
  if (!['create', 'verify', 'accept'].includes(command) || !directory || !scope || !keyPath || extra.length ||
      !/^[1-9][0-9]{0,15}$/u.test(revisionText ?? '') || (command !== 'create') !== Boolean(manifestPath) ||
      (command === 'accept') !== Boolean(statePath)) {
    process.stderr.write('Usage: node runtime/release_cli.mjs create DIR SCOPE RELEASE PRIVATE_KEY\n' +
      '       node runtime/release_cli.mjs verify DIR SCOPE RELEASE PUBLIC_KEY MANIFEST\n' +
      '       node runtime/release_cli.mjs accept DIR SCOPE RELEASE PUBLIC_KEY MANIFEST STATE_DB\n');
    return 2;
  }
  const paths = [keyPath, ...(manifestPath ? [manifestPath] : [])];
  const root = realpathSync(directory);
  if (paths.some((path) => artifactContains(root, realpathSync(path)))) {
    throw new Error('Keys and manifests must be outside the artifact directory');
  }
  const revision = Number(revisionText);
  const rawKey = collect(keyPath, 16 * 1024);
  if (command === 'create') {
    const key = createPrivateKey(rawKey);
    rawKey.fill(0);
    const manifest = createRelease(directory, scope, revision, key);
    process.stdout.write(JSON.stringify(manifest) + '\n');
    return 0;
  }
  const key = createPublicKey({ key: rawKey, format: 'pem', type: 'spki' });
  const manifest = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(collect(manifestPath, 8 * 1024 * 1024)));
  if (command === 'accept') {
    const result = verifyReleaseIdentity(directory, manifest, scope, revision, key);
    if (!result.verified) {
      process.stdout.write(JSON.stringify(result) + '\n');
      return 1;
    }
    const { DatabaseSync } = await import('node:sqlite');
    const database = new DatabaseSync(releaseStatePath(root, statePath));
    let status;
    try {
      database.exec('PRAGMA busy_timeout = 1000');
      status = new ReleaseLedger(database).activate(result.identity);
    } finally { database.close(); }
    const accepted = isAcceptedRelease(status);
    process.stdout.write(JSON.stringify({ verified: true, accepted, status, files: result.files }) + '\n');
    return accepted ? 0 : 1;
  }
  const result = verifyRelease(directory, manifest, scope, revision, key);
  process.stdout.write(JSON.stringify(result) + '\n');
  return result.verified ? 0 : 1;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch {
  process.stderr.write('AI-Defender: release input could not be read or validated.\n');
  process.exitCode = 2;
}

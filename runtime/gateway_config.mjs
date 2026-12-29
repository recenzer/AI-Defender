import { createPublicKey } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { releaseStatePath } from './release_ledger.mjs';
import { artifactContains, readRegular } from './release_manifest.mjs';
import { parseStrictJson } from './strict_json.mjs';

const decode = new TextDecoder('utf-8', { fatal: true });
const required = ['database', 'artifactRoot', 'manifest', 'module', 'scope', 'revision',
                  'issuerPublicKey', 'releasePublicKey', 'port'];

export function readText(path, limit) {
  const chunks = [];
  readRegular(path, limit, (chunk) => chunks.push(Buffer.from(chunk)));
  return decode.decode(Buffer.concat(chunks));
}

export function readGatewayConfig(configPath, { revocationOnly = false } = {}) {
  const file = resolve(configPath);
  const settings = parseStrictJson(readText(file, 8192));
  if (!settings || Object.keys(settings).length !== required.length ||
      !required.every((field) => Object.hasOwn(settings, field))) throw new Error('Invalid settings');
  const port = settings.port;
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid port');
  const base = dirname(file);
  const location = (key) => {
    if (typeof settings[key] !== 'string' || !settings[key].length) throw new Error('Invalid location');
    return resolve(base, settings[key]);
  };
  const configuredRoot = location('artifactRoot');
  const root = revocationOnly ? configuredRoot : realpathSync(configuredRoot);
  const keyPath = (name) => {
    const path = location(name);
    if (artifactContains(root, realpathSync(path))) throw new Error('Trust files must be separate');
    return path;
  };
  if (artifactContains(root, file)) throw new Error('Separate runtime state');
  const databasePath = releaseStatePath(root, location('database'));
  const publicKey = (name) => {
    const pem = readText(keyPath(name), 16 * 1024);
    if (!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?$/u.test(pem)) {
      throw new Error('Public PEM required');
    }
    return createPublicKey(pem);
  };
  const release = { scope: settings.scope, revision: settings.revision };
  if (!revocationOnly) release.key = publicKey('releasePublicKey');
  return { databasePath, root, release, modulePath: settings.module, port, issuer: publicKey('issuerPublicKey'),
           manifestPath: () => keyPath('manifest') };
}

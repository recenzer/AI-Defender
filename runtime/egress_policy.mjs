import { createEgressBroker } from './egress.mjs';
import { readRegular } from './release_manifest.mjs';

export function readEgressPolicy(file) {
  const chunks = [];
  readRegular(file, 64 * 1024, (chunk) => chunks.push(Buffer.from(chunk)));
  const decode = new TextDecoder('utf-8', { fatal: true });
  return JSON.parse(decode.decode(Buffer.concat(chunks)));
}

export function loadEgressPolicy(file) { return createEgressBroker(readEgressPolicy(file)); }

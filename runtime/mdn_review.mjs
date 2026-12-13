// Analyze only five selected fields with the official MDN Observatory functions.
// No scanner entry point, URL, network module, HTML, cookie or raw result is loaded.
import { readFileSync } from 'node:fs';
import { crossOriginOpenerPolicyTest } from './src/analyzer/tests/cross-origin-opener-policy.js';
import { crossOriginEmbedderPolicyTest } from './src/analyzer/tests/cross-origin-embedder-policy.js';
import { crossOriginResourcePolicyTest } from './src/analyzer/tests/cross-origin-resource-policy.js';
import { referrerPolicyTest } from './src/analyzer/tests/referrer-policy.js';
import { xContentTypeOptionsTest } from './src/analyzer/tests/x-content-type-options.js';

const tests = new Map([
  ['referrer-policy', referrerPolicyTest],
  ['cross-origin-opener-policy', crossOriginOpenerPolicyTest],
  ['cross-origin-embedder-policy', crossOriginEmbedderPolicyTest],
  ['cross-origin-resource-policy', crossOriginResourcePolicyTest],
  ['x-content-type-options', xContentTypeOptionsTest],
]);
const fields = JSON.parse(readFileSync(new URL('fields.json', import.meta.url), 'utf8'));
if (!Array.isArray(fields) || fields.length > 256) throw new Error('Invalid capture');
const headers = Object.create(null);
for (const item of fields) {
  if (!Array.isArray(item) || item.length !== 2) throw new Error('Invalid field');
  const [name, value] = item;
  if (!tests.has(name) || typeof value !== 'string' || value.length > 8192 || /[\u0000\r\n]/u.test(value)) {
    throw new Error('Unsupported field');
  }
  (headers[name] ??= []).push(value);
}
const requests = { responses: { auto: { headers } } };
const results = Array.from(tests.values(), test => test(requests).result);
process.stdout.write(JSON.stringify(results) + '\n');

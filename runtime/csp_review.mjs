// Analyze one response policy locally. No browser, URL fetch, template or user script is involved.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { CspParser } = require('./dist/parser.js');
const { CspEvaluator } = require('./dist/evaluator.js');
const { Type } = require('./dist/finding.js');
const syntax = require('./dist/checks/parser_checks.js');
const security = require('./dist/checks/security_checks.js');

const value = readFileSync(new URL('policy.txt', import.meta.url), 'utf8');
if (value.length < 1 || value.length > 8192 || /[,\r\n]/u.test(value)) throw new Error('Unsupported CSP');
const csp = new CspParser(value).csp;
const results = new CspEvaluator(csp).evaluate(
  [syntax.checkMissingSemicolon, syntax.checkInvalidKeyword, syntax.checkUnknownDirective],
  [security.checkMissingDirectives, security.checkNonceLength, security.checkSrcHttp],
);
const codes = new Set();
for (const entry of results) {
  const name = Type[entry.type];
  if (name === 'MISSING_DIRECTIVES') {
    if (['script-src', 'base-uri', 'object-src'].includes(entry.directive)) {
      codes.add('MISSING-' + entry.directive.toUpperCase());
    }
  } else if (['MISSING_SEMICOLON', 'UNKNOWN_DIRECTIVE', 'INVALID_KEYWORD', 'NONCE_LENGTH', 'SRC_HTTP'].includes(name)) {
    codes.add(name.replaceAll('_', '-'));
  }
}
process.stdout.write(JSON.stringify([...codes].sort()) + '\n');

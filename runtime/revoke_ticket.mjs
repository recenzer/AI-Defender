// Local operator control. No listener or signing presenter's key is required.
import { lstatSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { readGatewayConfig, readText } from './gateway_config.mjs';
import { revokeIssuedTicket } from './ticket_store.mjs';

try {
  if (process.argv.length !== 4) throw new Error('Expected config and signed ticket file');
  const config = readGatewayConfig(process.argv[2], { revocationOnly: true });
  const ticket = readText(process.argv[3], 1536).trim();
  const info = lstatSync(config.databasePath);
  if (!info.isFile() || info.nlink !== 1) throw new Error('Expected a local regular database');
  const db = new DatabaseSync(config.databasePath);
  try {
    db.exec('PRAGMA busy_timeout = 1000');
    const status = revokeIssuedTicket(db, ticket, config.issuer, config.release);
    process.stdout.write(JSON.stringify({ result: status }) + '\n');
    process.exitCode = status === 'revoked' ? 0 : status === 'unauthorized' ? 1 : 2;
  } finally {
    db.close();
  }
} catch {
  process.stderr.write('AI-Defender: ticket revocation could not be completed.\n');
  process.exitCode = 2;
}

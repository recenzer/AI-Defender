import { loadEgressPolicy } from './egress_policy.mjs';

const args = process.argv.slice(2);
const [action, file, route] = args;
try {
  if (!file || !((action === 'check' && args.length === 2) || (action === 'get' && args.length === 3))) {
    throw new Error('Invalid arguments');
  }
  const broker = loadEgressPolicy(file);
  if (action === 'check') {
    console.log(JSON.stringify({ status: 'ok' }));
  } else {
    const result = await broker.get({ route });
    console.log(JSON.stringify(result.status === 'ok' ? { status: 'ok', bytes: result.body.length }
      : { status: result.status }));
    if (result.status !== 'ok') process.exitCode = 1;
  }
} catch {
  console.error('Usage: node runtime/egress_cli.mjs check POLICY | get POLICY ROUTE');
  console.error('Expected a valid trusted egress policy.');
  process.exitCode = 2;
}

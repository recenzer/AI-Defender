import { loadEgressPolicy } from './egress_policy.mjs';
import { runWindowsBrokered } from './windows_brokered.mjs';

const [launcher, policyFile, rawTimeout, executable, ...args] = process.argv.slice(2);
try {
  if (!policyFile || !/^\d{3,5}$/u.test(rawTimeout ?? '')) throw new Error('Invalid arguments');
  const broker = loadEgressPolicy(policyFile);
  const result = await runWindowsBrokered({ launcher, executable, timeoutMs: Number(rawTimeout), broker, args });
  console.log(JSON.stringify(result));
  process.exitCode = result.status === 'exited' ? 0 : result.status === 'timeout' ? 1 : 2;
} catch {
  console.error('Usage: node runtime/windows_brokered_cli.mjs LAUNCHER POLICY TIMEOUT_MS ABSOLUTE-EXE [ARG...]');
  process.exitCode = 2;
}

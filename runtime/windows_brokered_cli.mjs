import { loadEgressPolicy } from './egress_policy.mjs';
import { loadLocalFileBroker } from './local_file_broker.mjs';
import { runWindowsBrokered } from './windows_brokered.mjs';

const input = process.argv.slice(2);
const local = input[0] === '--local-files';
if (local) input.shift();
const [launcher, policyFile, rawTimeout, executable, ...args] = input;
try {
  if (!policyFile || !/^\d{3,5}$/u.test(rawTimeout ?? '')) throw new Error('Invalid arguments');
  const broker = local ? loadLocalFileBroker(policyFile) : loadEgressPolicy(policyFile);
  const result = await runWindowsBrokered({ launcher, executable, timeoutMs: Number(rawTimeout), broker, args });
  console.log(JSON.stringify(result));
  process.exitCode = result.status === 'exited' ? 0 : result.status === 'timeout' ? 1 : 2;
} catch {
  console.error('Usage: node runtime/windows_brokered_cli.mjs [--local-files] LAUNCHER POLICY TIMEOUT_MS ABSOLUTE-EXE [ARG...]');
  process.exitCode = 2;
}

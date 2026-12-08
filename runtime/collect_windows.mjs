import { spawnSync } from 'node:child_process';
import { win32 } from 'node:path';
import { nowSeconds, observationsFresh, signObservation, validChallenge, validObservationDescriptor }
  from './snapshot_attestation.mjs';

const maxBytes = 16 * 1024;
const decode = new TextDecoder('utf-8', { fatal: true });
const profileNames = ['Domain', 'Private', 'Public'];
const defenderFlags = ['AMServiceEnabled', 'AntivirusEnabled', 'RealTimeProtectionEnabled'];
const modes = new Set([null, 'Normal', 'Passive Mode', 'SxS Passive Mode', 'EDR Block Mode']);
const firewallQuery = String.raw`NetSecurity\Get-NetFirewallProfile -PolicyStore ActiveStore |
  Microsoft.PowerShell.Utility\Select-Object Name,@{n='Enabled';e={[string]$_.Enabled}},
  @{n='DefaultInboundAction';e={[string]$_.DefaultInboundAction}}`;
const defenderQuery = String.raw`CimCmdlets\Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender'
  -ClassName MSFT_MpComputerStatus -OperationTimeoutSec 5 |
  Microsoft.PowerShell.Utility\Select-Object AMRunningMode,AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled`;

function readProvider(powershell, windows, query) {
  // These are fixed native commands. No input from the project or the challenge becomes shell text.
  const command = String.raw`$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';
    $env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules');
    [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);
    Microsoft.PowerShell.Utility\ConvertTo-Json -Compress -Depth 3 -InputObject @(${query})`
    .replace(/\s*\n\s*/gu, ' ');
  const result = spawnSync(powershell, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', command], {
    cwd: windows, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
    timeout: 10000, maxBuffer: maxBytes,
  });
  if (result.error || result.status !== 0 || result.stderr.length) return null;
  try { return JSON.parse(decode.decode(result.stdout)); } catch { return null; }
}

function normalizeFirewall(rows) {
  if (!Array.isArray(rows) || rows.length !== profileNames.length) return null;
  const profiles = [];
  for (const Name of profileNames) {
    const matches = rows.filter((item) => item?.Name === Name);
    if (matches.length !== 1) return null;
    const [row] = matches;
    profiles.push({ Name, Enabled: row.Enabled === 'True' ? true : row.Enabled === 'False' ? false : null,
      DefaultInboundAction: ['Allow', 'Block'].includes(row.DefaultInboundAction) ? row.DefaultInboundAction : null });
  }
  return { policy_store: 'ActiveStore', profiles };
}

function normalizeDefender(rows) {
  if (!Array.isArray(rows) || rows.length !== 1 || typeof rows[0] !== 'object' || !rows[0]) return null;
  const [row] = rows;
  const mode = row.AMRunningMode === 'Passive' ? 'Passive Mode' : row.AMRunningMode;
  const defender = { AMRunningMode: modes.has(mode) ? mode : null };
  for (const flag of defenderFlags) defender[flag] = typeof row[flag] === 'boolean' ? row[flag] : null;
  return defender;
}

function acquireLocalWindows() {
  const windows = process.env.SystemRoot;
  if (process.platform !== 'win32' || !windows || !/^[a-z]:\\/iu.test(windows) ||
      windows !== win32.normalize(windows)) throw new Error('Requires native Windows PowerShell');
  const platformDirectory = process.arch === 'ia32' ? 'Sysnative' : 'System32';
  const powershell = win32.join(windows, platformDirectory, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  return Buffer.from(JSON.stringify({ firewall: normalizeFirewall(readProvider(powershell, windows, firewallQuery)),
    defender: normalizeDefender(readProvider(powershell, windows, defenderQuery)) }));
}

function exact(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every((name) => Object.hasOwn(value, name));
}

const optionalBool = (value) => value === null || typeof value === 'boolean';

function validFirewall(firewall) {
  return firewall === null || (exact(firewall, ['policy_store', 'profiles']) && firewall.policy_store === 'ActiveStore' &&
    Array.isArray(firewall.profiles) && firewall.profiles.length === profileNames.length &&
    firewall.profiles.every((profile, index) => exact(profile, ['Name', 'Enabled', 'DefaultInboundAction']) &&
      profile.Name === profileNames[index] && optionalBool(profile.Enabled) &&
      [null, 'Allow', 'Block'].includes(profile.DefaultInboundAction)));
}

function validDefender(defender) {
  return defender === null || (exact(defender, ['AMRunningMode', ...defenderFlags]) &&
    modes.has(defender.AMRunningMode) && defenderFlags.every((flag) => optionalBool(defender[flag])));
}

// The optional acquisition function is for trusted adapters/fixtures, not selected by the command line.
export function collectWindowsSnapshot(acquire = acquireLocalWindows) {
  const raw = acquire();
  if (!(raw instanceof Uint8Array) || raw.byteLength === 0 || raw.byteLength > maxBytes) {
    throw new Error('Invalid Windows observation');
  }
  const snapshot = JSON.parse(decode.decode(raw));
  if (!exact(snapshot, ['firewall', 'defender']) || !validFirewall(snapshot.firewall) ||
      !validDefender(snapshot.defender) || (!snapshot.firewall && !snapshot.defender)) {
    throw new Error('Invalid Windows observation');
  }
  return snapshot;
}

export function signWindowsSnapshot({ context, check, target, key }, { acquire, now = nowSeconds } = {}) {
  const started = now();
  if (!validChallenge(context) || !observationsFresh(context, [], started) ||
      !validObservationDescriptor(check, 'windows', target) || key?.type !== 'private' ||
      key.asymmetricKeyType !== 'ed25519') throw new Error('Invalid Windows observation request');
  const snapshot = collectWindowsSnapshot(acquire);
  if (!snapshot.firewall || !snapshot.defender || !observationsFresh(context, [started], now())) {
    throw new Error('Windows observation unavailable or expired');
  }
  const body = Buffer.from(JSON.stringify(snapshot), 'utf8');
  return signObservation(context, check, 'windows', target, body, key, started);
}

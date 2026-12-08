import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { networkInterfaces, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { createEgressBroker } from '../runtime/egress.mjs';
import { runWindowsBrokered } from '../runtime/windows_brokered.mjs';

function execute(executable, args, env) {
  return new Promise((resolve, reject) => {
    execFile(executable, args, { env, windowsHide: true, timeout: 13000 }, (error, stdout, stderr) => {
      if (error && typeof error.code !== 'number') reject(error);
      else resolve({ code: error?.code ?? 0, stdout: stdout.trim(), stderr: stderr.trim() });
    });
  });
}

const enabled = process.platform === 'win32' && process.env.AIDEFENDER_TEST_WINDOWS_APPCONTAINER === '1';
test('Windows AppContainer blocks direct local TCP connections, protected reads and child processes',
  { skip: !enabled && 'Set AIDEFENDER_TEST_WINDOWS_APPCONTAINER=1 on Windows 11 x64' }, async (t) => {
    const here = dirname(fileURLToPath(import.meta.url));
    const windows = process.env.SystemRoot;
    const csc = join(windows, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
    const icacls = join(windows, 'System32', 'icacls.exe');
    const root = mkdtempSync(join(tmpdir(), 'aidefender-appcontainer-test-'));
    const fixtureDir = join(root, 'shared-probe');
    const probe = join(fixtureDir, 'probe.exe');
    const launcher = join(root, 'launcher.exe');
    const canary = join(root, 'private.txt');
    t.after(() => {
      for (const file of [probe, launcher, canary]) if (existsSync(file)) unlinkSync(file);
      if (existsSync(fixtureDir)) rmdirSync(fixtureDir);
      rmdirSync(root);
    });
    mkdirSync(fixtureDir);
    writeFileSync(canary, 'private fixture');
    const build = (path, output) => spawnSync(csc, ['/nologo', '/warnaserror', '/optimize+', '/platform:x64',
      '/r:System.ServiceProcess.dll', `/out:${output}`, path], { windowsHide: true, encoding: 'utf8' });
    for (const [source, output] of [[resolve(here, '..', 'runtime', 'windows_appcontainer.cs'), launcher],
      [join(here, 'windows_appcontainer_probe.cs'), probe]]) {
      const result = build(source, output);
      assert.equal(result.status, 0, String(result.error ?? result.stdout));
    }
    // Share only the generated benign fixture with AppContainers. The canary and launcher retain their ACLs.
    const grant = spawnSync(icacls, [fixtureDir, '/grant', '*S-1-15-2-1:(OI)(CI)(RX)'], { windowsHide: true });
    assert.equal(grant.status, 0, String(grant.error ?? grant.stderr));
    const env = { ...process.env, AIDEFENDER_PRIVATE_FIXTURE: 'fixture-only' };
    const switched = async (args, deadline = '4000') =>
      execute(launcher, ['--timeout-ms', deadline, probe, ...args], env);
    const exits = async (args, expected) => {
      const result = await switched(args);
      assert.equal(result.code, 0, result.stderr || result.stdout);
      assert.deepEqual(JSON.parse(result.stdout), { status: 'exited', exitCode: expected });
    };

    await t.test('program runs and receives exact arguments', async () => {
      assert.equal((await execute(probe, ['ok'], env)).code, 17);
      await exits(['ok'], 17);
      await exits(['arguments', '', 'two words', 'quote"value', 'ending\\'], 17);
      const invalid = await execute(launcher, ['--timeout-ms', '4000', 'probe.exe', 'ok'], env);
      assert.equal(invalid.code, 2);
      assert.equal(invalid.stdout, '');
    });

    const localLan = Object.values(networkInterfaces()).flat().find((item) => item?.family === 'IPv4' && !item.internal);
    const listeners = [['IPv4 loopback', '127.0.0.1'], ['IPv6 loopback', '::1'],
      ['local non-loopback IPv4', localLan?.address]];
    for (const [label, address] of listeners) {
      await t.test(`the same listener is reachable outside and blocked inside (${label})`,
        { skip: !address && 'No local IPv4 network interface' }, async (networkTest) => {
        let accepts = 0;
        const server = createServer((socket) => { accepts++; socket.end(Buffer.from([71])); });
        try {
          server.listen(0, address);
          await once(server, 'listening');
          const args = ['socket', address, String(server.address().port)];
          const baseline = await execute(probe, args, env);
          if (address === '::1' && baseline.code === 42) {
            networkTest.skip('Host also denies the unisolated IPv6 TCP probe');
            return;
          }
          assert.equal(baseline.code, 0);
          assert.equal(accepts, 1);
          const isolated = await switched(args);
          assert.equal(isolated.code, 0, isolated.stderr || isolated.stdout);
          const reply = JSON.parse(isolated.stdout);
          assert.equal(reply.status, 'exited');
          // WFP can deny connect directly or drop the traffic at the listener. In the latter
          // case the probe returns from its own bounded connect, and never reaches receive.
          assert.ok([42, 46].includes(reply.exitCode), isolated.stdout);
          networkTest.diagnostic(reply.exitCode === 42 ? 'Winsock returned access denied'
            : 'No TCP accept during the probe; controls before and after used the same listener');
          assert.equal(accepts, 1);
          assert.equal((await execute(probe, args, env)).code, 0);
          assert.equal(accepts, 2);
        } finally { await new Promise((resolve) => server.close(resolve)); }
      });
    }

    await t.test('host file and environment controls succeed outside and are denied inside', async () => {
      assert.equal((await execute(probe, ['file', canary], env)).code, 0);
      assert.equal((await execute(probe, ['env'], env)).code, 0);
      await exits(['file', canary], 43);
      await exits(['env'], 44);
    });

    await t.test('child processes are denied and the job stops overdue execution', async () => {
      assert.equal((await execute(probe, ['spawn'], env)).code, 0);
      await exits(['spawn'], 45);
      const overdue = await switched(['wait'], '500');
      assert.equal(overdue.code, 1, overdue.stderr);
      assert.deepEqual(JSON.parse(overdue.stdout), { status: 'timeout' });
    });

    function brokeredProbe(mode, broker, { timeoutMs = 6000, args = [] } = {}) {
      return runWindowsBrokered({ launcher, executable: probe, timeoutMs, broker, args: ['broker', mode, ...args] });
    }

    function routePolicy() {
      return { version: 1, denyCidrs: [], routes: [
        { id: 'status', url: 'https://approved.example.com/status', maxBytes: 1024 * 1024, timeoutMs: 5000 },
        { id: 'second', url: 'https://approved.example.com/another', maxBytes: 128, timeoutMs: 1500 },
      ] };
    }

    await t.test('the same isolated process can call the broker and still cannot connect directly', async () => {
      let accepted = 0;
      const observed = [];
      const broker = createEgressBroker(routePolicy(), {
        async lookup(host) { observed.push(host); return ['93.184.216.34']; },
        async transport(route) { observed.push(route.path); return { status: 'ok', body: Buffer.from('fixture') }; },
      });
      const host = '127.0.0.1';
      const server = createServer((socket) => { accepted++; socket.end(Buffer.from([71])); });
      try {
        server.listen(0, host);
        await once(server, 'listening');
        const args = [host, String(server.address().port)];
        assert.equal((await execute(probe, ['socket', ...args], env)).code, 0);
        const outcome = await brokeredProbe('isolated', broker, { args });
        assert.deepEqual(outcome, { status: 'exited', exitCode: 17, request: 'ok' });
        assert.deepEqual(observed, ['approved.example.com', '/status']);
        assert.equal(accepted, 1);
        assert.equal((await execute(probe, ['socket', ...args], env)).code, 0);
        assert.equal(accepted, 2);
      } finally { await new Promise((resolve) => server.close(resolve)); }
    });

    await t.test('unlisted or malformed routes never cause DNS, and a second route is ignored', async () => {
      const hits = [];
      const broker = createEgressBroker(routePolicy(), {
        async lookup(host) { hits.push(host); return ['93.184.216.34']; },
        async transport(route) { hits.push(route.path); return { status: 'ok', body: Buffer.from('fixture') }; },
      });
      for (const mode of ['unknown', 'url', 'bytes', 'oversize']) {
        assert.deepEqual(await brokeredProbe(mode, broker), { status: 'exited', exitCode: 17, request: 'denied' }, mode);
      }
      assert.deepEqual(hits, []);
      assert.deepEqual(await brokeredProbe('two', broker), { status: 'exited', exitCode: 17, request: 'ok' });
      assert.deepEqual(hits, ['approved.example.com', '/status']);

      const cli = resolve(here, '..', 'runtime', 'windows_brokered_cli.mjs');
      const policy = resolve(here, '..', 'examples', 'egress-policy.json');
      const result = await execute(process.execPath, [cli, launcher, policy, '3000', probe, 'broker', 'unknown'], env);
      assert.equal(result.code, 0, result.stderr);
      assert.deepEqual(JSON.parse(result.stdout), { status: 'exited', exitCode: 17, request: 'denied' });
    });

    await t.test('incomplete requests, unread responses and child exit keep execution bounded', async () => {
      let lookups = 0;
      const large = createEgressBroker(routePolicy(), {
        async lookup() { lookups++; return ['93.184.216.34']; },
        async transport() { return { status: 'ok', body: Buffer.alloc(1024 * 1024) }; },
      });
      assert.deepEqual(await brokeredProbe('fragment', large, { timeoutMs: 1150 }), { status: 'timeout', request: 'none' });
      assert.equal(lookups, 0);
      assert.deepEqual(await brokeredProbe('stall', large, { timeoutMs: 1150 }), { status: 'timeout', request: 'ok' });
      assert.equal(lookups, 1);

      let cancelled = false;
      const waiting = createEgressBroker(routePolicy(), {
        lookup: (_name, signal) => new Promise((_resolve, reject) => {
          signal.addEventListener('abort', () => { cancelled = true; reject(signal.reason); }, { once: true });
        }),
      });
      assert.deepEqual(await brokeredProbe('leave', waiting), { status: 'exited', exitCode: 17, request: 'pending' });
      assert.equal(cancelled, true);
    });
  });

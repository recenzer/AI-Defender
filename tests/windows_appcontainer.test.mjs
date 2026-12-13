import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { networkInterfaces, tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { performance } from 'node:perf_hooks';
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
    const aclFixtures = join(root, 'acl-fixtures');
    const sharedCanary = join(aclFixtures, 'app-packages.txt');
    const restrictedCanary = join(aclFixtures, 'restricted-app-packages.txt');
    t.after(() => {
      for (const file of [probe, launcher, canary, sharedCanary, restrictedCanary]) {
        if (existsSync(file)) unlinkSync(file);
      }
      if (existsSync(fixtureDir)) rmdirSync(fixtureDir);
      if (existsSync(aclFixtures)) rmdirSync(aclFixtures);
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

    await t.test('LPAC ignores the ordinary application-packages ACL and keeps a restricted-package grant', async () => {
      // Use a native reader that can run without the framework probe's CLR startup access.
      const readFixture = join(windows, 'System32', 'findstr.exe');
      const readArgs = (file) => ['/L', '/C:private fixture', file];
      mkdirSync(aclFixtures);
      const directoryGrant = spawnSync(icacls, [aclFixtures, '/grant', '*S-1-15-2-1:(RX)', '*S-1-15-2-2:(RX)'],
        { windowsHide: true });
      assert.equal(directoryGrant.status, 0, String(directoryGrant.error ?? directoryGrant.stderr));
      for (const [file, grantSpec] of [
        [sharedCanary, '*S-1-15-2-1:(R)'],
        [restrictedCanary, '*S-1-15-2-2:(R)'],
      ]) {
        writeFileSync(file, 'private fixture');
        const result = spawnSync(icacls, [file, '/grant', grantSpec], { windowsHide: true });
        assert.equal(result.status, 0, String(result.error ?? result.stderr));
      }
      assert.equal((await execute(readFixture, readArgs(sharedCanary), env)).code, 0);
      assert.equal((await execute(readFixture, readArgs(restrictedCanary), env)).code, 0);
      const ordinary = await execute(launcher, ['--stdio', '--timeout-ms', '4000', readFixture,
        ...readArgs(sharedCanary)], env);
      assert.equal(ordinary.code, 0, ordinary.stderr);
      assert.deepEqual(JSON.parse(ordinary.stderr), { status: 'exited', exitCode: 0 });
      assert.equal(ordinary.stdout, 'private fixture');

      for (const [file, allowed] of [[restrictedCanary, true], [sharedCanary, false], [canary, false]]) {
        const result = await execute(launcher, ['--lpac', '--stdio', '--timeout-ms', '4000', readFixture,
          ...readArgs(file)], env);
        assert.equal(result.code, 0, result.stderr || result.stdout);
        const status = JSON.parse(result.stderr);
        assert.equal(status.status, 'exited');
        assert.ok((allowed ? [0] : [1, 2]).includes(status.exitCode), result.stderr);
        assert.equal(result.stdout, allowed ? 'private fixture' : '');
      }
    });

    await t.test('child processes are denied and the job stops overdue execution', async () => {
      assert.equal((await execute(probe, ['spawn'], env)).code, 0);
      await exits(['spawn'], 45);
      const overdue = await switched(['wait'], '500');
      assert.equal(overdue.code, 1, overdue.stderr);
      assert.deepEqual(JSON.parse(overdue.stdout), { status: 'timeout' });
    });

    await t.test('temporary profiles are removed after exit and timeout with an open file', async () => {
      for (const [mode, timeout, code, status] of [
        ['exit', '4000', 0, { status: 'exited', exitCode: 17 }],
        ['wait', '2000', 1, { status: 'timeout' }],
      ]) {
        const result = await execute(launcher, ['--stdio', '--timeout-ms', timeout, probe, 'profile', mode], env);
        assert.equal(result.code, code, result.stderr);
        assert.deepEqual(JSON.parse(result.stderr), status);
        const packages = join(env.LOCALAPPDATA, 'Packages');
        const [profile] = relative(packages, result.stdout).split(sep);
        assert.match(profile, /^AI-Defender\.Run\.[0-9a-f]{32}$/iu);
        assert.equal(existsSync(join(packages, profile)), false, 'profile storage remains after the launcher exited');
      }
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

    const python = process.env.AIDEFENDER_TEST_PYTHON;
    await t.test('the local broker returns approved bytes after the source changes',
      { skip: (!python || !isAbsolute(python)) && 'Set AIDEFENDER_TEST_PYTHON to a trusted absolute executable' }, async (files) => {
        const source = join(root, 'approved.txt');
        const policy = join(root, 'read-policy.json');
        const requests = join(root, 'read-requests.json');
        const snapshot = join(root, 'read-snapshot.json');
        files.after(() => {
          for (const file of [source, policy, requests, snapshot]) if (existsSync(file)) unlinkSync(file);
        });
        writeFileSync(source, 'fixture');
        writeFileSync(policy, JSON.stringify({ version: 1, allow: [{ action: 'read_file', paths: ['approved.txt'] }] }));
        writeFileSync(requests, JSON.stringify({ version: 1, files: [
          { route: 'status', path: 'approved.txt', sha256: createHash('sha256').update('fixture').digest('hex') },
        ] }));
        const prepared = spawnSync(python, ['-B', '-m', 'aidefender', 'guard-export', '--workspace', root,
          '--policy', policy, '--requests', requests], { cwd: resolve(here, '..'), encoding: 'utf8' });
        assert.equal(prepared.status, 0, String(prepared.error ?? prepared.stderr));
        writeFileSync(snapshot, prepared.stdout);
        writeFileSync(source, 'changed after export');
        await exits(['file', source], 43);
        const cli = resolve(here, '..', 'runtime', 'windows_brokered_cli.mjs');
        for (const [mode, request] of [['two', 'ok'], ['unknown', 'denied']]) {
          const result = await execute(process.execPath, [cli, '--local-files', launcher, snapshot, '5000',
            probe, 'broker', mode], env);
          assert.equal(result.code, 0, result.stderr);
          assert.deepEqual(JSON.parse(result.stdout), { status: 'exited', exitCode: 17, request });
        }
      });

    await t.test('an overdue frame is discarded before broker dispatch even when the timer has not run', async (t) => {
      const timeoutMs = 6000;
      let tick = 0;
      t.mock.method(performance, 'now', () => tick);
      let requests = 0;
      const outcome = brokeredProbe('unknown', {
        get() { requests++; return { status: 'denied' }; },
      }, { timeoutMs });
      tick = timeoutMs;
      assert.deepEqual(await outcome, { status: 'timeout', request: 'none' });
      assert.equal(requests, 0);
    });

    await t.test('a reply that becomes ready at the deadline is discarded and the request is aborted', async (t) => {
      const timeoutMs = 6000;
      let tick = 0;
      t.mock.method(performance, 'now', () => tick);
      let signal;
      const outcome = await brokeredProbe('unknown', {
        get(request, attempt) {
          assert.deepEqual(request, { route: 'missing' });
          signal = attempt;
          tick = timeoutMs;
          return { status: 'denied' };
        },
      }, { timeoutMs });
      assert.deepEqual(outcome, { status: 'timeout', request: 'pending' });
      assert.equal(signal?.aborted, true);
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

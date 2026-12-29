'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const pkgDir = path.join(__dirname, '..');
const root = path.join(pkgDir, '..');
const launcher = path.join(pkgDir, 'bin', 'agentixlite.js');
const pkg = require(path.join(pkgDir, 'package.json'));
const isLinuxX64 = process.platform === 'linux' && process.arch === 'x64';

test('package version matches pyproject.toml', () => {
  const pyproject = fs.readFileSync(path.join(root, 'pyproject.toml'), 'utf8');
  assert.strictEqual(pkg.version, pyproject.match(/^version = "([^"]+)"/m)[1]);
});

test('server.json matches package.json version, name, and mcpName', () => {
  const server = JSON.parse(fs.readFileSync(path.join(root, 'server.json'), 'utf8'));
  assert.strictEqual(server.name, pkg.mcpName);
  assert.strictEqual(server.version, pkg.version);
  assert.ok(server.description.length <= 100, `description too long (${server.description.length} > 100)`);
  const npmPkg = server.packages.find((p) => p.registryType === 'npm');
  assert.ok(npmPkg, 'server.json must declare an npm package');
  assert.strictEqual(npmPkg.identifier, pkg.name);
  assert.strictEqual(npmPkg.version, pkg.version);
});

test('pinned SHA256 matches the committed gateway binary', () => {
  const digest = crypto.createHash('sha256')
    .update(fs.readFileSync(path.join(root, 'bin', 'agentix-mcp-linux-amd64')))
    .digest('hex');
  assert.ok(fs.readFileSync(launcher, 'utf8').includes(`'${digest}'`));
});

test('server/discover over STDIO reports the package version', {
  skip: !isLinuxX64,
}, () => {
  const res = spawnSync(process.execPath, [launcher], {
    input: '{"jsonrpc":"2.0","id":1,"method":"server/discover"}\n',
    encoding: 'utf8',
    timeout: 10000,
  });
  const reply = JSON.parse(res.stdout.split('\n')[0]);
  assert.strictEqual(reply.result._meta['io.modelcontextprotocol/serverInfo'].version, pkg.version);
});

test('refuses to run a modified binary', {
  skip: !isLinuxX64,
}, (t) => {
  const tmp = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'agentixlite-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  fs.mkdirSync(path.join(tmp, 'bin'));
  fs.mkdirSync(path.join(tmp, 'vendor'));
  fs.copyFileSync(launcher, path.join(tmp, 'bin', 'agentixlite.js'));
  fs.writeFileSync(path.join(tmp, 'vendor', 'agentix-mcp-linux-amd64'), '#!/bin/sh\necho tampered\n', { mode: 0o755 });
  const res = spawnSync(process.execPath, [path.join(tmp, 'bin', 'agentixlite.js')], { encoding: 'utf8' });
  assert.strictEqual(res.status, 1);
  assert.match(res.stderr, /SHA256 mismatch/);
  assert.doesNotMatch(res.stdout, /tampered/);
});

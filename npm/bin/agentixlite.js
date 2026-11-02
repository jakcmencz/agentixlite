#!/usr/bin/env node
'use strict';

const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const BINARY = path.join(__dirname, '..', 'vendor', 'agentix-mcp-linux-amd64');
const SHA256 = '8ebd5d2c516b377f31f041e4810655bdf4c5660239aae99fe59655cde2684059';

function fail(message) {
  process.stderr.write(`agentixlite: ${message}\n`);
  process.exit(1);
}

if (process.platform !== 'linux' || process.arch !== 'x64') {
  fail(`only linux/x64 is supported (got ${process.platform}/${process.arch})`);
}

let digest;
try {
  digest = crypto.createHash('sha256').update(fs.readFileSync(BINARY)).digest('hex');
} catch (err) {
  fail(`cannot read gateway binary: ${err.message}`);
}
if (digest !== SHA256) {
  fail(`gateway binary SHA256 mismatch (expected ${SHA256}, got ${digest}); refusing to run`);
}

const child = spawn(BINARY, process.argv.slice(2), { stdio: 'inherit' });
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(signal, () => child.kill(signal));
}
child.on('error', (err) => fail(err.message));
child.on('exit', (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  process.exit(code ?? 1);
});

'use strict';

const fs = require('node:fs');
const path = require('node:path');

const pkg = path.join(__dirname, '..');
const root = path.join(pkg, '..');

fs.mkdirSync(path.join(pkg, 'vendor'), { recursive: true });
fs.copyFileSync(
  path.join(root, 'bin', 'agentix-mcp-linux-amd64'),
  path.join(pkg, 'vendor', 'agentix-mcp-linux-amd64'),
);
fs.chmodSync(path.join(pkg, 'vendor', 'agentix-mcp-linux-amd64'), 0o755);
fs.copyFileSync(path.join(root, 'LICENSE'), path.join(pkg, 'LICENSE'));

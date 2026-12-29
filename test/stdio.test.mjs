import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { closeSync, openSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import Ajv from 'ajv';

import {
  contentLengthInput,
  initializeMessage,
  ndjsonInput,
  parseContentLengthFrames,
  parseNdjson,
  runServerInput,
} from '../testkit/stdio.mjs';
import { SERVER_VERSION } from '../src/server.mjs';

test('stdio server handles newline-delimited initialize, initialized notification, ping and tools/list', async () => {
  const run = await runServerInput(ndjsonInput([
    initializeMessage(1),
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'ping' },
    { jsonrpc: '2.0', id: 3, method: 'tools/list' },
  ]));

  assert.equal(run.code, 0);
  assert.equal(run.stderr, '');
  const responses = parseNdjson(run.stdout);
  assert.deepEqual(responses.map((message) => message.id), [1, 2, 3]);
  assert.equal(responses[0].result.protocolVersion, '2025-11-25');
  assert.equal(responses[0].result.serverInfo.name, 'cage-mcp-server');
  assert.deepEqual(responses[1].result, {});
  assert.equal(responses[2].result.tools.length, 10);
  assert.ok(responses[2].result.tools.every((tool) => typeof tool.inputSchema === 'object'));
  for (const tool of responses[2].result.tools) {
    assert.equal(tool.outputSchema.type, 'object', tool.name);
    assert.deepEqual(tool.outputSchema.required, ['ok'], tool.name);
    assert.equal(tool.outputSchema.properties.ok.type, 'boolean', tool.name);
  }
});

test('the command prints its version and its help, and then ends', () => {
  const command = fileURLToPath(new URL('../bin/cage-mcp-server.mjs', import.meta.url));
  const start = (option) => spawnSync(process.execPath, [command, option], { encoding: 'utf8', timeout: 20_000 });
  for (const option of ['--version', '-v']) {
    const run = start(option);
    assert.equal(run.status, 0, option);
    assert.equal(run.stdout, `${SERVER_VERSION}\n`, option);
  }
  for (const option of ['--help', '-h']) {
    const run = start(option);
    assert.equal(run.status, 0, option);
    assert.ok(run.stdout.startsWith(`cage-mcp-server ${SERVER_VERSION}\n`), option);
    assert.match(run.stdout, /--version/, option);
  }
});

test('stdio server handles strict Content-Length framing and a live tool call', async () => {
  const run = await runServerInput(contentLengthInput([
    initializeMessage(1),
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'audit_path',
        arguments: { path: 'safe/file.txt', root: '/sandbox' },
      },
    },
  ]));

  assert.equal(run.code, 0);
  assert.equal(run.stderr, '');
  assert.match(run.stdout, /^Content-Length: \d+\r\n\r\n/);
  const responses = parseContentLengthFrames(run.stdoutBuffer);
  assert.deepEqual(responses.map((message) => message.id), [1, 2]);
  assert.equal(responses[1].result.structuredContent.ok, true);
  assert.equal(responses[1].result.structuredContent.resolvedPath, path.resolve('/sandbox', 'safe/file.txt'));
  assert.equal(responses[1].result.isError, false);
});

test('initialize negotiates an older supported version and falls back for an unknown version', async () => {
  const older = initializeMessage(1);
  older.params.protocolVersion = '2025-06-18';
  const unknown = initializeMessage(2);
  unknown.params.protocolVersion = '1999-01-01';
  const run = await runServerInput(ndjsonInput([older, unknown]));
  assert.equal(run.code, 0);
  const responses = parseNdjson(run.stdout);
  assert.equal(responses[0].result.protocolVersion, '2025-06-18');
  assert.equal(responses[1].result.protocolVersion, '2025-11-25');
});

test('newline and Content-Length frames can be processed in one stdio session', async () => {
  const newline = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }) + '\n';
  const framedBody = JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' });
  const framed = `Content-Length: ${Buffer.byteLength(framedBody)}\r\n\r\n${framedBody}`;
  const run = await runServerInput(newline + framed);
  assert.equal(run.code, 0);
  assert.equal(run.stderr, '');
  const firstEnd = run.stdout.indexOf('\n') + 1;
  const first = JSON.parse(run.stdout.slice(0, firstEnd));
  assert.equal(first.id, 1);
  assert.equal(first.result && Object.keys(first.result).length, 0);
  const rest = run.stdoutBuffer.subarray(firstEnd);
  const responses = parseContentLengthFrames(rest);
  assert.equal(responses.length, 1);
  assert.equal(responses[0].id, 2);
});

// Issue #5: the server is intentionally lenient about the MCP lifecycle (see README, "Lifecycle").
test('stdio server answers ping, tools/list and tools/call before initialize (intentionally lenient)', async () => {
  const run = await runServerInput(ndjsonInput([
    { jsonrpc: '2.0', id: 'p', method: 'ping' },
    { jsonrpc: '2.0', id: 'l', method: 'tools/list' },
    {
      jsonrpc: '2.0',
      id: 'c',
      method: 'tools/call',
      params: { name: 'audit_json', arguments: { json: '{"__proto__":{"x":1}}' } },
    },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
  ]));

  assert.equal(run.code, 0);
  assert.equal(run.stderr, '');
  const responses = parseNdjson(run.stdout);
  // Three requests, three responses; the notification gets none.
  assert.deepEqual(responses.map((message) => message.id), ['p', 'l', 'c']);
  assert.ok(responses.every((message) => message.error === undefined));
  assert.deepEqual(responses[0].result, {});
  assert.equal(responses[1].result.tools.length, 10);
  assert.equal(responses[2].result.isError, false);
  assert.equal(responses[2].result.structuredContent.ok, false);
});

test('stdio server behaves the same after initialize as before it (issue #5)', async () => {
  const call = (id) => ({
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: { name: 'audit_json', arguments: { json: '{"__proto__":{"x":1}}' } },
  });
  const run = await runServerInput(ndjsonInput([
    call(1),
    initializeMessage(2),
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    call(3),
    { jsonrpc: '2.0', id: 4, method: 'ping' },
  ]));

  assert.equal(run.code, 0);
  const responses = parseNdjson(run.stdout);
  assert.deepEqual(responses.map((message) => message.id), [1, 2, 3, 4]);
  assert.equal(responses[1].result.serverInfo.name, 'cage-mcp-server');
  assert.deepEqual(responses[2].result, responses[0].result);
  assert.deepEqual(responses[3].result, {});
});

test('lint operational failure carries schema-valid structured content over stdio', async () => {
  const temporaryDirectory = await mkdtemp(path.join(os.tmpdir(), 'cage-schema-test-'));
  try {
    // A real filesystem failure, isolated to the child process on Unix and Windows.
    const missingDirectory = path.join(temporaryDirectory, 'missing');
    const run = await runServerInput(ndjsonInput([
      { jsonrpc: '2.0', id: 1, method: 'tools/list' },
      {
        jsonrpc: '2.0', id: 2, method: 'tools/call',
        params: { name: 'lint_security_code', arguments: { code: 'export const x = 1;' } },
      },
    ]), {
      env: { ...process.env, TMPDIR: missingDirectory, TMP: missingDirectory, TEMP: missingDirectory },
    });
    assert.equal(run.code, 0);
    assert.equal(run.stderr, '');
    const [listed, called] = parseNdjson(run.stdout);
    const schema = listed.result.tools.find((tool) => tool.name === 'lint_security_code').outputSchema;
    const validate = new Ajv({ allErrors: true }).compile(schema);
    assert.equal(called.result.isError, true);
    assert.equal(called.result.structuredContent.ok, false);
    assert.equal(called.result.structuredContent.error.code, 'ENOENT');
    assert.equal(validate(called.result.structuredContent), true, JSON.stringify(validate.errors));
  } finally {
    await rm(temporaryDirectory, { recursive: true, force: true });
  }
});

test('CLI exits unsuccessfully when stdout cannot store a response', { skip: process.platform !== 'linux' }, () => {
  const output = openSync('/dev/full', 'w');
  try {
    const bin = fileURLToPath(new URL('../bin/cage-mcp-server.mjs', import.meta.url));
    const run = spawnSync(process.execPath, [bin], {
      input: ndjsonInput([{ jsonrpc: '2.0', id: 1, method: 'ping' }]),
      stdio: ['pipe', output, 'pipe'],
      timeout: 10000,
    });
    assert.ifError(run.error);
    assert.equal(run.status, 1);
    assert.equal(run.stderr.toString(), '');
  } finally {
    closeSync(output);
  }
});

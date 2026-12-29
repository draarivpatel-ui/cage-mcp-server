// Every tool once through a real MCP stdio session, with a benign and an unsafe audit input.
import assert from 'node:assert/strict';
import test from 'node:test';

import { buildSecurityHeaders } from 'headersafe';
import { createZipBuffer } from 'zipcage';

import {
  initializeMessage,
  ndjsonInput,
  parseNdjson,
  runServerInput,
} from '../testkit/stdio.mjs';

const zip = (name) => createZipBuffer([{ name, data: 'x' }], { validate: false }).toString('base64');

const cases = [
  ['audit_path', { path: 'safe/file.txt', root: '/sandbox' }, { path: '../escape', root: '/sandbox' }, false],
  ['audit_headers', { headers: buildSecurityHeaders() }, { headers: {} }, false],
  ['audit_redirect', { target: '/safe', allowedHosts: ['example.com'] }, { target: 'https://evil.example', allowedHosts: ['example.com'] }, false],
  ['audit_env', { dotenv: 'PORT=8080\n' }, { dotenv: 'A=1\nA=2\n' }, false],
  ['audit_cookie', { mode: 'parse', header: 'a=1' }, { mode: 'parse', header: 'a=1; a=2' }, false],
  ['audit_zip_entries', { archiveBase64: zip('safe.txt') }, { archiveBase64: zip('../escape') }, false],
  ['redact_log', { text: 'ordinary bounded log' }, { text: 'token=synthetic' }, true],
  ['audit_cors', { policy: { allowedOrigins: ['https://example.com'] } }, { policy: { allowedOrigins: '*', credentials: true } }, false],
  ['audit_json', { json: '{"safe":true}' }, { json: '{"a":1,"a":2}' }, false],
  ['lint_security_code', { code: 'export const x = 1;\n', filename: 'snippet.mjs' }, { code: 'eval(input);\n', filename: 'snippet.mjs' }, true],
];

test('every tool answers good and bad input through the real MCP stdio protocol', async () => {
  const messages = [
    initializeMessage('initialize'),
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 'list', method: 'tools/list' },
  ];
  const expected = new Map();
  for (const [name, good, bad, badStaysOk] of cases) {
    for (const [kind, args, ok] of [['good', good, true], ['bad', bad, badStaysOk]]) {
      const id = `${name}:${kind}`;
      expected.set(id, { name, kind, ok });
      messages.push({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: { name, arguments: args },
      });
    }
  }

  const run = await runServerInput(ndjsonInput(messages), { timeoutMs: 20000 });
  assert.equal(run.code, 0, run.stderr);
  assert.equal(run.stderr, '');
  const responses = parseNdjson(run.stdout);
  assert.equal(responses.length, 2 + cases.length * 2);
  assert.equal(responses[0].result.protocolVersion, '2025-11-25');
  assert.deepEqual(responses[1].result.tools.map((tool) => tool.name).sort(), cases.map(([name]) => name).sort());

  for (const response of responses.slice(2)) {
    const item = expected.get(response.id);
    assert.ok(item, `unexpected response id ${response.id}`);
    assert.equal(response.error, undefined, `${response.id}: ${JSON.stringify(response.error)}`);
    assert.equal(response.result.isError, false, response.id);
    const structured = response.result.structuredContent;
    assert.equal(typeof structured.ok, 'boolean', response.id);
    assert.equal(structured.ok, item.ok, response.id);
    if (item.name === 'redact_log' && item.kind === 'bad') {
      assert.equal(structured.redacted.includes('synthetic'), false);
    }
    if (item.name === 'lint_security_code' && item.kind === 'bad') {
      assert.ok(structured.findingsTotal > 0);
    }
  }
});

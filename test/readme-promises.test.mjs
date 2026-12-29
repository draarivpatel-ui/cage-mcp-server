// What the README promises about results: unsafe input is never reported as ok, and every request gets its answer.
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import Ajv from 'ajv';
import { buildSecurityHeaders } from 'headersafe';

import { handleJsonRpcMessage } from '../src/server.mjs';
import { TOOL_DEFINITIONS, callTool } from '../src/tools.mjs';

const request = (name, args) => ({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name, arguments: args } });
const goodCsp = "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const goodCookie = '__Host-a=b; Path=/; Secure; HttpOnly; SameSite=Lax';

test('names every object has are not tools', async () => {
  for (const name of ['toString', 'constructor', 'valueOf', '__proto__', 'hasOwnProperty']) {
    const response = await handleJsonRpcMessage(request(name, {}));
    assert.equal(response.error?.code, -32602, name);
    assert.equal(response.error.data.unknownTool, true, name);
  }
});

test('a refused request keeps its id, so the client is not left waiting', async () => {
  const pollution = JSON.parse('{"record":{"constructor":"x"}}');
  assert.equal((await handleJsonRpcMessage(request('redact_log', pollution))).id, 7);
  assert.equal((await handleJsonRpcMessage({ jsonrpc: '2.1', id: 'a', method: 'ping' })).id, 'a');
  assert.equal((await handleJsonRpcMessage({ jsonrpc: '2.0', id: 3 })).id, 3);
  assert.equal((await handleJsonRpcMessage({ jsonrpc: '2.0', id: { bad: true }, method: 'ping' })).id, null);
});

test('lint_security_code does not say ok for code it did not scan', async () => {
  const code = 'eval(input);\n';
  const skipped = await callTool('lint_security_code', { code, maxFileSize: 5 });
  assert.equal(skipped.ok, false);
  assert.equal(skipped.error.code, 'CAGE_MCP_SNIPPET_NOT_SCANNED');
  assert.equal(Object.hasOwn(skipped, 'scannedFilename'), false);
  const { outputSchema } = TOOL_DEFINITIONS.find((tool) => tool.name === 'lint_security_code');
  assert.equal(new Ajv().validate(outputSchema, skipped), true);
  assert.equal((await callTool('lint_security_code', { code: 'const a = 1;\n' })).ok, true);
});

test('lint_security_code says when it could read only a part of a workflow', async () => {
  const code = ['on: pull_request', 'permissions: {}', 'jobs:', '  a:', '    runs-on: ubuntu-latest', '    steps:',
    '      - env:', '          T: ${{ github.event.pull_request.title }}', '        run: |', '          echo "$T', ''].join('\n');
  const { complete, incomplete, summary, diagnostics } = await callTool('lint_security_code', { code, filename: 'ci.yml' });
  assert.equal(complete, false);
  assert.equal(summary.complete, false);
  assert.ok(incomplete.length > 0);
  assert.match(diagnostics[0].message, /never closes/);
});

test('lint_security_code applies the GitHub Actions rules to workflow files', async () => {
  const code = [
    'on: pull_request_target', 'permissions: write-all', 'jobs:', '  a:', '    runs-on: ubuntu-latest', '    steps:',
    '      - uses: some/action@main', '      - run: echo "${{ github.event.pull_request.title }}"', ''
  ].join('\n');
  for (const filename of ['ci.yml', 'release.yaml']) {
    const result = await callTool('lint_security_code', { code, filename });
    const rules = result.findings.map((finding) => finding.ruleId);
    for (const rule of ['actions/script-injection', 'actions/unpinned-action', 'actions/write-all-permissions']) {
      assert.ok(rules.includes(rule), `${filename} ${rule}`);
    }
    assert.ok(result.findings.every((finding) => finding.file === filename));
    assert.equal(rules.includes('repo/missing-security-policy'), false);
  }
  const compose = await callTool('lint_security_code', { code: 'services:\n  web:\n    image: nginx\n', filename: 'compose.yml' });
  assert.equal(compose.ok, true);
  assert.ok(compose.findings.some((finding) => finding.ruleId === 'container/compose-mutable-image'));
});

test('audit_headers judges only what it was given', async () => {
  const csp = await callTool('audit_headers', { csp: goodCsp });
  assert.equal(csp.ok, true);
  assert.deepEqual(csp.missingRecommendedHeaders, []);
  assert.equal((await callTool('audit_headers', { setCookie: goodCookie })).ok, true);
  assert.equal((await callTool('audit_headers', { csp: 'default-src *' })).ok, false);

  const { 'Content-Security-Policy': baselineCsp, ...rest } = buildSecurityHeaders();
  assert.equal((await callTool('audit_headers', { headers: rest, csp: baselineCsp })).ok, true);
  const missing = await callTool('audit_headers', { headers: rest });
  assert.deepEqual(missing.missingRecommendedHeaders, ['Content-Security-Policy']);
});

test('audit_headers does not skip a header because a second one was given', async () => {
  const headers = { ...buildSecurityHeaders() };
  const twoCookies = await callTool('audit_headers', { headers: { ...headers, 'Set-Cookie': 'a=b' }, setCookie: goodCookie });
  assert.equal(twoCookies.cookieAudits.length, 2);
  assert.equal(twoCookies.ok, false);
  const twice = await callTool('audit_headers', { headers: { ...headers, 'x-frame-options': 'ALLOWALL', 'X-Frame-Options': 'DENY' } });
  assert.equal(twice.ok, false);
  assert.ok(twice.validationFindings.some((finding) => finding.code === 'CAGE_MCP_DUPLICATE_HEADER'));
});

test('audit_path reports encoded traversal unless asked not to', async () => {
  for (const input of ['%2e%2e/etc/passwd', '%252e%252e/etc/passwd']) {
    assert.equal((await callTool('audit_path', { path: input })).ok, false, input);
    assert.equal((await callTool('audit_path', { path: input, decodeCheck: false })).ok, true, input);
  }
  assert.equal((await callTool('audit_path', { path: 'docs/my%20file.txt' })).ok, true);
});

test('audit_path never resolves against the folder the server runs in', async () => {
  const foreignRoot = os.platform() === 'win32' ? '/srv' : 'C:\\srv';
  const result = await callTool('audit_path', { path: 'a.txt', root: foreignRoot }).catch((error) => error);
  if (os.platform() === 'win32') assert.equal(path.isAbsolute(result.resolvedPath), true);
  else assert.equal(result.name, 'ToolInputError');
});

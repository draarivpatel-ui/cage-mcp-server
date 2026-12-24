import assert from 'node:assert/strict';
import test from 'node:test';

import { callTool } from '../src/tools.mjs';

test('redact_log output is masked at every maxLength', async () => {
  const token = `ghp_${'a1B2'.repeat(9)}`;
  for (let maxLength = 20; maxLength <= 60; maxLength += 1) {
    const { redacted } = await callTool('redact_log', { text: `token ${token} end`, maxLength });
    assert.equal(redacted.includes('ghp_a1'), false, `maxLength ${maxLength}: ${redacted}`);
    assert.ok(redacted.length <= maxLength, `maxLength ${maxLength}`);
  }
  const long = await callTool('redact_log', { text: `${'x'.repeat(4066)} ${token} end` });
  assert.equal(long.redacted.includes('ghp_a1'), false);
});

test('redact_log masks text with line breaks and control characters', async () => {
  const lines = await callTool('redact_log', { text: 'first line\npassword=hunter2hunter2\nlast' });
  assert.equal(lines.redacted.includes('hunter2'), false);
  assert.equal(lines.redacted.includes('\n'), false);
  const extra = await callTool('redact_log', { text: 'pw a\tb-secret here', extraSecrets: ['a\tb-secret'] });
  assert.equal(extra.redacted.includes('b-secret'), false);
  const hidden = await callTool('redact_log', { text: `gh\u001b[0mp_${'a1B2'.repeat(9)}` });
  assert.equal(hidden.redacted.includes('a1B2'), false);
});

test('redact_log masks secrets in coloured logs and written line breaks', async () => {
  const esc = '\u001b';
  const token = `ghp_${'a1B2'.repeat(9)}`;
  const inputs = [
    `first\n${esc}[32m${token}${esc}[0m`,
    `first\npassword=${esc}[31ma1B2a1B2a1B2${esc}[0m`,
    `first\n${esc}[1mCookie: id=a1B2a1B2a1B2`,
    `${token.slice(0, 28)}${esc}[31m${token.slice(28)}`,
    `Authorization: Bearer ${token.slice(4, 14)}${esc}[0m${token.slice(14)}`,
    `INFO${esc}[0m${token}`,
    `first\n\u009b32m${token}`,
    `${esc}]8;;https://example.test${esc}\\${token}${esc}]8;;${esc}\\`,
    `first\\npassword=a1B2a1B2a1B2`,
    `{"log":"\\u001b[32m${token}\\u001b[0m\\n"}`,
    'Proxy-Authorization: Digest username="u", response="a1B2a1B2a1B2"',
  ];
  for (const input of inputs) {
    for (const args of [{ text: input }, { text: input, mode: 'strip' }, { record: { line: input } }]) {
      const { redacted } = await callTool('redact_log', args);
      assert.equal(JSON.stringify(redacted).includes('a1B2'), false, JSON.stringify(args));
    }
  }
  const split = await callTool('redact_log', { text: `${token.slice(0, 28)}\u200b${token.slice(28)}`, mode: 'strip' });
  assert.equal(split.redacted, '[REDACTED]');
  const plain = await callTool('redact_log', { text: `${esc}[32mINFO${esc}[0m user bob logged in\n` });
  assert.equal(plain.redacted, 'INFO user bob logged in\\n');
});

test('redact_log masks a key and its value after an authorization name', async () => {
  const lines = [
    ['check authorization: password: a1B2a1B2', 'check authorization: password: [REDACTED]'],
    ['Failed authorization: api_key: a1B2a1B2', 'Failed authorization: api_key: [REDACTED]'],
    ['authorization: token = a1B2a1B2', 'authorization: token = [REDACTED]'],
    ['Failed authorization: set-cookie: sid=a1B2a1B2', 'Failed authorization: set-cookie: [REDACTED]'],
    ['Authorization: a1B2a1B2', 'Authorization: [REDACTED]'],
    ['authorization: role-based', 'authorization: role-based'],
  ];
  for (const [input, expected] of lines) {
    for (const mode of ['escape', 'strip']) {
      assert.equal((await callTool('redact_log', { text: input, mode })).redacted, expected);
      assert.equal((await callTool('redact_log', { record: { line: input }, mode })).redacted.line, expected);
    }
  }
});

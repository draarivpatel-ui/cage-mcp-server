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

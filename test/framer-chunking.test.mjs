// Deterministic chunk-boundary coverage for HybridJsonRpcFramer (issue #3). Real stdio traffic can
// split a frame at any byte, so every fixture is parsed once in a single write and then again for
// every split offset (and every pair of offsets for the short fixture); the messages, their
// framing kinds and any framing errors must not change. No randomness, no server process.
import assert from 'node:assert/strict';
import test from 'node:test';

import { HybridJsonRpcFramer } from '../src/server.mjs';

function frame(json) {
  const body = Buffer.from(json, 'utf8');
  return Buffer.concat([Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, 'latin1'), body]);
}

function run(chunks, options = {}) {
  const events = [];
  const framer = new HybridJsonRpcFramer({
    onMessage: (message, kind) => events.push(['message', kind, message]),
    onFramingError: (reason, kind) => events.push(['error', kind, reason]),
    ...options,
  });
  for (const chunk of chunks) framer.write(chunk);
  framer.end();
  return events;
}

function splitAt(payload, offsets) {
  const chunks = [];
  let start = 0;
  for (const offset of offsets) {
    chunks.push(payload.subarray(start, offset));
    start = offset;
  }
  chunks.push(payload.subarray(start));
  return chunks.filter((chunk) => chunk.length > 0);
}

// A mixed stream: NDJSON (LF and CRLF endings), Content-Length frames with multibyte UTF-8 bodies,
// and a lower-case header name.
const MIXED = Buffer.concat([
  Buffer.from('{"jsonrpc":"2.0","id":1,"method":"ping"}\n', 'utf8'),
  frame('{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"q":"café 中文 \u{1f680}"}}'),
  Buffer.from('{"jsonrpc":"2.0","id":3,"method":"ping"}\r\n', 'utf8'),
  Buffer.from('content-length: 40\r\n\r\n{"jsonrpc":"2.0","id":4,"method":"ping"}', 'latin1'),
  frame('{"jsonrpc":"2.0","id":5,"result":{}}'),
]);

test('mixed stream: single write parses five messages of both framings', () => {
  const events = run([MIXED]);
  assert.deepEqual(
    events.map(([type, kind]) => `${type}:${kind}`),
    ['message:ndjson', 'message:content-length', 'message:ndjson', 'message:content-length', 'message:content-length'],
  );
  assert.deepEqual(events.map(([, , message]) => JSON.parse(message).id), [1, 2, 3, 4, 5]);
});

test('mixed stream: identical events for a split at every byte offset', () => {
  const expected = run([MIXED]);
  for (let offset = 1; offset < MIXED.length; offset++) {
    assert.deepEqual(run(splitAt(MIXED, [offset])), expected, `split at ${offset}`);
  }
});

test('mixed stream: identical events when written one byte at a time', () => {
  const bytes = [...MIXED].map((byte) => Buffer.from([byte]));
  assert.deepEqual(run(bytes), run([MIXED]));
});

test('short fixture: identical events for every pair of split offsets', () => {
  const short = Buffer.concat([frame('{"id":1}'), Buffer.from('{"id":2}\n', 'utf8')]);
  const expected = run([short]);
  for (let a = 1; a < short.length; a++) {
    for (let b = a + 1; b < short.length; b++) {
      assert.deepEqual(run(splitAt(short, [a, b])), expected, `split at ${a},${b}`);
    }
  }
});

test('named boundaries: inside Content-Length, inside CRLF CRLF and inside a multibyte body', () => {
  const body = '{"q":"\u{1f600}中"}';
  const payload = frame(body);
  const text = payload.toString('latin1');
  const expected = run([payload]);
  assert.deepEqual(expected, [['message', 'content-length', body]]);
  const headerEnd = text.indexOf('\r\n\r\n');
  const emoji = payload.indexOf(Buffer.from('\u{1f600}', 'utf8'));
  const named = {
    'inside the header name': text.indexOf('Length'),
    'inside the colon and space': text.indexOf(':') + 1,
    'inside the length digits': text.indexOf(':') + 3,
    'between CR and LF': headerEnd + 1,
    'between the two CRLFs': headerEnd + 2,
    'between the last CR and LF': headerEnd + 3,
    'right after the header': headerEnd + 4,
    'inside a 4-byte UTF-8 character': emoji + 2,
    'one byte before the end of the body': payload.length - 1,
  };
  for (const [label, offset] of Object.entries(named)) {
    assert.ok(offset > 0 && offset < payload.length, label);
    assert.deepEqual(run(splitAt(payload, [offset])), expected, label);
  }
});

test('framing errors are reported the same way at every split', () => {
  const fixtures = {
    'non-numeric Content-Length': Buffer.from('Content-Length: abc\r\n\r\n{"id":9}\n{"id":10}\n', 'latin1'),
    'Content-Length over the limit': Buffer.concat([
      Buffer.from('Content-Length: 64\r\n\r\n', 'latin1'),
      Buffer.alloc(64, 0x61),
      Buffer.from('{"id":11}\n', 'utf8'),
    ]),
    'NDJSON line over the limit': Buffer.concat([Buffer.alloc(80, 0x62), Buffer.from('\n{"id":12}\n', 'utf8')]),
    'invalid UTF-8 body': Buffer.concat([
      Buffer.from('Content-Length: 3\r\n\r\n', 'latin1'),
      Buffer.from([0xff, 0xfe, 0xfd]),
      Buffer.from('{"id":13}\n', 'utf8'),
    ]),
    'stream ends inside a frame': Buffer.from('Content-Length: 20\r\n\r\n{"id":', 'latin1'),
  };
  const options = { maxMessageBytes: 32 };
  for (const [label, payload] of Object.entries(fixtures)) {
    const expected = run([payload], options);
    assert.ok(expected.some(([type]) => type === 'error'), `${label} reports an error`);
    for (let offset = 1; offset < payload.length; offset++) {
      assert.deepEqual(run(splitAt(payload, [offset]), options), expected, `${label} split at ${offset}`);
    }
  }
});

function assertChunkInvariant(payload, options, expected) {
  assert.deepEqual(run([payload], options), expected, 'whole input');
  for (let offset = 1; offset < payload.length; offset++) {
    assert.deepEqual(run(splitAt(payload, [offset]), options), expected, `split at ${offset}`);
  }
  assert.deepEqual(run([...payload].map((byte) => Buffer.from([byte])), options), expected, 'bytewise');
}

test('LF-only header discards its body before the next CRLF frame at every split', () => {
  const body = '{"id":1}';
  const payload = Buffer.concat([Buffer.from(`Content-Length: ${body.length}\n\n${body}`), frame('{"id":2}')]);
  assertChunkInvariant(payload, {}, [
    ['error', 'content-length', 'Content-Length headers must terminate with CRLF CRLF'],
    ['message', 'content-length', '{"id":2}'],
  ]);
});

test('header byte limit rejects terminated and unterminated blocks at every split', () => {
  const options = { maxHeaderBytes: 21 };
  for (const ending of ['\r\n\r\n', '\n\n', '\n']) {
    const payload = Buffer.from(`Content-Length: 0000001${ending}{"id":2}\n`);
    assertChunkInvariant(payload, options, [
      ['error', 'content-length', 'Content-Length header block exceeded the bounded size'],
      ['message', 'ndjson', '{"id":2}'],
    ]);
  }
});

test('header text at the byte limit permits split CRLF and LF terminators', () => {
  const header = 'Content-Length: 8';
  const options = { maxHeaderBytes: header.length };
  for (const maxHeaderBytes of [header.length, header.length + 1]) {
    assertChunkInvariant(Buffer.from(`${header}\r\n\r\n{"id":1}`), { maxHeaderBytes }, [
      ['message', 'content-length', '{"id":1}'],
    ]);
  }
  assertChunkInvariant(Buffer.from(`${header}\n\n{"id":1}`), options, [
    ['error', 'content-length', 'Content-Length headers must terminate with CRLF CRLF'],
  ]);
});

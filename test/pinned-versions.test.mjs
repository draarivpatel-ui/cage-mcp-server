// The README names the backing package versions it documents. Exact pins may be newer,
// but they may never silently fall behind the documented versions.
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

function semverParts(version) {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
  assert.ok(match, `${version} is not an exact semver version`);
  return match.slice(1).map(Number);
}

function compareSemver(left, right) {
  const a = semverParts(left);
  const b = semverParts(right);
  for (let index = 0; index < 3; index += 1) {
    if (a[index] !== b[index]) return a[index] - b[index];
  }
  return 0;
}

test('pinned backing packages are not older than the versions named in the README', async () => {
  const pkg = JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8'));
  const readme = await fs.readFile(path.join(root, 'README.md'), 'utf8');
  for (const [name, pinned] of Object.entries(pkg.dependencies)) {
    const match = readme.match(new RegExp('`' + name + '` (\\d+\\.\\d+\\.\\d+)'));
    assert.ok(match, `README tool table does not name a version for ${name}`);
    assert.ok(
      compareSemver(pinned, match[1]) >= 0,
      `${name} is pinned at ${pinned}, older than README version ${match[1]}`,
    );
  }
});

// Repository URL validation: only real github.com owner/repo shapes pass.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { parseRepoUrl } = require('../server/lib/github');

test('accepts normal repository URLs', () => {
  assert.deepEqual(parseRepoUrl('https://github.com/AhmedDula/repolens'), { owner: 'AhmedDula', repo: 'repolens' });
  assert.deepEqual(parseRepoUrl('github.com/AhmedDula/repolens'), { owner: 'AhmedDula', repo: 'repolens' });
  assert.deepEqual(parseRepoUrl('https://www.github.com/AhmedDula/repolens.git'), { owner: 'AhmedDula', repo: 'repolens' });
  assert.deepEqual(parseRepoUrl('https://github.com/AhmedDula/repolens/tree/main'), { owner: 'AhmedDula', repo: 'repolens' });
  assert.deepEqual(parseRepoUrl('https://github.com/owner/.github'), { owner: 'owner', repo: '.github' });
  assert.deepEqual(parseRepoUrl('https://github.com/some-owner/my_repo.js'), { owner: 'some-owner', repo: 'my_repo.js' });
});

test('rejects non-GitHub, insecure and traversal shapes', () => {
  const bad = [
    'http://github.com/owner/repo',
    'https://evil.com/owner/repo',
    'https://github.com.evil.com/owner/repo',
    'https://github.com/../etc',
    'https://github.com/owner/..',
    'https://github.com/owner/.',
    'https://github.com/-owner/repo',
    'https://github.com/owner-/repo',
    'https://github.com/ow--ner/repo',
    'git@github.com:owner/repo.git',
    'https://github.com/owner',
    'https://github.com/owner/repo/extra/path',
    'https://user:pass@github.com/owner/repo',
    '',
    null,
    42
  ];
  for (const input of bad) {
    assert.equal(parseRepoUrl(input), null, String(input));
  }
});

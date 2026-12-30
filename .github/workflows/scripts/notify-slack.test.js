const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { buildText, withWaitsOn } = require('./notify-slack.js');

const base = {
  SRC_PR: '15000',
  SRC_URL: 'https://github.com/projectcalico/calico/pull/15000',
  SRC_TITLE: 'Fix thing',
  RUN_URL: 'https://example.com/run/1',
  EE_REPO: 'tigera/calico-private',
};
const osTag = '<https://github.com/projectcalico/calico/pull/15000|【OS】>';

test('held: two entries', () => {
  const { text } = buildText({
    ...base,
    MODE: 'held',
    WAITS_ON: JSON.stringify([
      { oss_pr: 14805, sha: 'abcdef1234', ee_pr: 16240, held: false },
      { oss_pr: 15001, sha: 'bbbbbbbbbb', ee_pr: 0, held: false },
    ]),
  });
  assert.strictEqual(text, [
    `#15000 ${osTag} *Fix thing*`,
    ':double_vertical_bar:  Your OSS PR is held: it depends on earlier OSS PRs whose picks to Enterprise `master` have not merged yet.',
    '*Waiting on:* #14805 (<https://github.com/tigera/calico-private/pull/16240|calico-private#16240>), #15001 (no pick yet)',
    'It will be picked automatically once they merge. <https://example.com/run/1|See the run>.',
  ].join('\n'));
});

test('held: merger wording, SHA fallback, held flag', () => {
  const { text } = buildText({
    ...base,
    MODE: 'held',
    NOTIFY_AS: 'merger',
    WAITS_ON: JSON.stringify([{ oss_pr: 0, sha: 'abcdef1234', ee_pr: 16240, held: true }]),
  });
  const lines = text.split('\n');
  assert.ok(lines[1].includes('The OSS PR you merged is held'));
  assert.strictEqual(lines[2],
    '*Waiting on:* abcdef1 (<https://github.com/tigera/calico-private/pull/16240|calico-private#16240>), held');
});

test('held: malformed or empty WAITS_ON', () => {
  for (const w of ['not json', '[]', '', undefined]) {
    const { text } = buildText({ ...base, MODE: 'held', WAITS_ON: w });
    assert.strictEqual(text.split('\n')[2], '*Waiting on:* earlier OSS PRs');
  }
});

test('escalated unchanged', () => {
  const { text } = buildText({ ...base, MODE: 'escalated', ESCALATION_REASON: 'bad', NOTIFY_AS: 'merger' });
  assert.strictEqual(text, [
    `#15000 ${osTag} *Fix thing*`,
    ':warning:  The OSS PR you merged could NOT be auto-cherry-picked to Enterprise `master`.',
    '*Reason:*  bad.',
    '<https://example.com/run/1|See the run>.',
  ].join('\n'));
});

test('noop unchanged', () => {
  const { text } = buildText({ ...base, MODE: 'noop' });
  assert.strictEqual(text, [
    `#15000 ${osTag} *Fix thing*`,
    ':information_source:  Nothing to cherry-pick to Enterprise `master`: the change is already present or was superseded.',
    '<https://example.com/run/1|See the run>.',
  ].join('\n'));
});

test('picked unchanged', () => {
  const { text } = buildText({
    ...base, EE_PR_URL: 'https://github.com/x/y/pull/9', OUTCOME: 'conflict', CONFLICT_SEVERITY: 'heavy',
  });
  assert.strictEqual(text, [
    `#15000 ${osTag} <https://github.com/x/y/pull/9|【PR】> *Fix thing*`,
    ':cherries:  Your OSS PR has been auto-cherry-picked to Enterprise `master`.',
    ':warning:  Heavy conflict, AI-resolved. <https://github.com/x/y/pull/9|Please review> closely.',
  ].join('\n'));
});

test('held: null and non-object entries do not crash', () => {
  const { text } = buildText({ ...base, MODE: 'held', WAITS_ON: '[null]' });
  assert.strictEqual(text.split('\n')[2], '*Waiting on:* earlier OSS PRs');
  const r = buildText({ ...base, MODE: 'held', WAITS_ON: JSON.stringify([null, 5, { oss_pr: 7, ee_pr: 0 }]) });
  assert.strictEqual(r.text.split('\n')[2], '*Waiting on:* #7 (no pick yet)');
});

test('held: entry values are sanitized', () => {
  const { text } = buildText({
    ...base, MODE: 'held',
    WAITS_ON: JSON.stringify([{ oss_pr: '1|x', sha: 'a<b>|*cdefgh', ee_pr: '9>y' }]),
  });
  assert.strictEqual(text.split('\n')[2], '*Waiting on:* abcdefg (no pick yet)');
});

test('held: WAITS_ON_FILE wins over WAITS_ON', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'notify-'));
  const f = path.join(dir, 'waits-on.json');
  fs.writeFileSync(f, JSON.stringify([{ oss_pr: 14805, ee_pr: 16240 }]) + '\n');
  try {
    const { text } = buildText(withWaitsOn({ ...base, MODE: 'held', WAITS_ON: '[]', WAITS_ON_FILE: f }));
    assert.match(text, /\*Waiting on:\* #14805 \(<https:\/\/github.com\/tigera\/calico-private\/pull\/16240\|calico-private#16240>\)/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('held: missing WAITS_ON_FILE degrades; unset falls back to WAITS_ON', () => {
  const missing = withWaitsOn({ ...base, MODE: 'held', WAITS_ON_FILE: '/nonexistent/waits-on.json' });
  assert.match(buildText(missing).text, /\*Waiting on:\* earlier OSS PRs/);
  const envOnly = withWaitsOn({ ...base, MODE: 'held', WAITS_ON: JSON.stringify([{ oss_pr: 7, ee_pr: 0 }]) });
  assert.match(buildText(envOnly).text, /\*Waiting on:\* #7 \(no pick yet\)/);
});

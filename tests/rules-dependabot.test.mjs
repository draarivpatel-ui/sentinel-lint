import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const RULE = 'actions/dependabot-external-code';
const ALLOW = 'insecure-external-code-execution: allow';

test('Dependabot reports external code only on updates that use a registry', async (t) => {
  const result = await scanTree(t, {
    '.github/dependabot.yml': [
      'version: 2',
      'updates:',
      `  - ${ALLOW}`,
      '    registries: [private-gems]',
      `  - ${ALLOW}`,
      '    registries: []',
      `  - ${ALLOW}`,
    ].join('\n'),
    '.github/dependabot.yaml': [
      'updates:',
      '  - registries: "*"',
      `    ${ALLOW}`,
      '',
    ].join('\r\n'),
  });
  assert.deepEqual(byRule(result, RULE).map(({ file, line, column, severity, cwe }) => ({
    file, line, column, severity, cwe,
  })), [
    { file: '.github/dependabot.yaml', line: 3, column: 5, severity: 'warning', cwe: 'CWE-829' },
    { file: '.github/dependabot.yml', line: 3, column: 5, severity: 'warning', cwe: 'CWE-829' },
  ]);
});

test('Dependabot resolves aliases for the setting and list of registries', async (t) => {
  const result = await scanTree(t, {
    '.github/dependabot.yml': [
      'example-policy: &policy allow',
      'example-registries: &registries [private-gems]',
      'updates:',
      '  - insecure-external-code-execution: *policy',
      '    registries: *registries',
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, RULE).map(({ line, column }) => [line, column]), [[4, 5]]);
});

test('Dependabot ignores deny, other values, unrelated keys, comments and other files', async (t) => {
  const result = await scanTree(t, {
    '.github/dependabot.yml': [
      ALLOW,
      'registries: [private-gems]',
      'updates:',
      '  - insecure-external-code-execution: deny',
      '    registries: [private-gems]',
      '  - insecure-external-code-execution: [allow]',
      '    registries: [private-gems]',
      '  - insecure-external-code-execution: {mode: allow}',
      '    registries: [private-gems]',
      `  - # ${ALLOW}`,
      '    registries: [private-gems]',
      `  - nested: {${ALLOW}}`,
      '    registries: [private-gems]',
      `  - ${ALLOW}`,
      '    registries: private-gems',
      `  - ${ALLOW}`,
      '    registries: [""]',
    ].join('\n'),
    'docs/dependabot.yml': `updates: [{${ALLOW}, registries: [private-gems]}]\n`,
  });
  assert.equal(result.stats.ruleErrors, 0);
  assert.deepEqual(byRule(result, RULE), []);
});

test('Dependabot skips unsupported ecosystems and keeps findings for unknown ecosystems', async (t) => {
  const result = await scanTree(t, {
    '.github/dependabot.yml': [
      'updates:',
      ...['bundler', 'mix', 'pip', 'npm', '[npm]'].flatMap((ecosystem) => [
        `  - package-ecosystem: ${ecosystem}`,
        '    registries: [private-registry]',
        `    ${ALLOW}`,
      ]),
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, RULE).map(({ line }) => line), [4, 7, 10, 16]);
});

test('a Dependabot reader limit is a work limit, not a syntax error', async (t) => {
  const result = await scanTree(t, {
    '.github/dependabot.yml': `x: ${'['.repeat(300)}${']'.repeat(300)}\nupdates: []\n`,
  });
  assert.deepEqual(result.incomplete.map((entry) => entry.code), ['yaml-work-limit']);
});

test('a workflow past the reader depth is a work limit, not a syntax error', async (t) => {
  const result = await scanTree(t, {
    '.github/workflows/deep.yml': `x: ${'['.repeat(3000)}${']'.repeat(3000)}\non: push\njobs: {}\n`,
  });
  assert.deepEqual([...new Set(result.incomplete.map((entry) => entry.code))], ['workflow-parser-work-limit']);
});

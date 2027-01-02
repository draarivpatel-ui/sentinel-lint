import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BUILTIN_RULES, RULE_COUNT } from '../src/rules/index.mjs';
import { scanTree } from './helpers.mjs';

async function read(relative) {
  return (await readFile(new URL(`../${relative}`, import.meta.url), 'utf8')).replaceAll('\r\n', '\n');
}

function slugify(heading) {
  return heading
    .toLowerCase()
    .replace(/[^a-z0-9 -]/g, '')
    .trim()
    .replace(/ +/g, '-');
}

test('the README lists every built in rule', async () => {
  const readme = await read('README.md');
  for (const rule of BUILTIN_RULES) {
    assert.ok(readme.includes(rule.id), `README.md does not mention ${rule.id}`);
  }
});

test('docs/rules.md has an anchor for every built in rule', async () => {
  const docs = await read('docs/rules.md');
  const anchors = new Set([...docs.matchAll(/^#{2,4} (.+)$/gm)].map((match) => slugify(match[1])));
  for (const rule of BUILTIN_RULES) {
    const anchor = rule.id.replace(/[^A-Za-z0-9-]/g, '').toLowerCase();
    assert.ok(anchors.has(anchor), `docs/rules.md needs a heading for ${rule.id}`);
  }
});

test('the README states the current rule count and a test count', async () => {
  const readme = await read('README.md');
  assert.match(readme, new RegExp(`\\b${RULE_COUNT}\\b security rules`));
  const tests = /More than (\d+) tests/.exec(readme);
  assert.ok(tests !== null, 'README.md must state how many tests there are');
  assert.ok(Number(tests[1]) >= 1000);
});

test('the README area rule counts match the built in rules', async () => {
  const readme = await read('README.md');
  const section = /## What it checks\n\n([^]*?)\n\n<details>/.exec(readme)?.[1] ?? '';
  const actual = new Map([...section.matchAll(/^\| ([^|\n]+) \| (\d+) \|/gm)]
    .map((match) => [match[1], Number(match[2])]));
  const labels = new Map(Object.entries({
    'GitHub Actions': 'actions',
    'AI agent instructions': 'agent',
    Containers: 'container',
    Kubernetes: 'k8s',
    'CircleCI': 'circleci',
    'GitLab CI': 'gitlab',
    'MCP manifests': 'mcp',
    'Source hygiene': 'repo',
    'Supply chain': 'supply-chain',
    Terraform: 'terraform',
    'Attack chains': 'chain',
  }));
  const expected = new Map([...labels].map(([label, category]) => [
    label,
    BUILTIN_RULES.filter((rule) => rule.category === category).length,
  ]));
  assert.deepEqual(actual, expected);
  assert.equal([...actual.values()].reduce((sum, count) => sum + count, 0), RULE_COUNT);
});

test('the fileTypes docs name files that mappings cannot reach', async () => {
  const docs = await read('docs/configuration.md');
  assert.match(docs, /never enters outside `\.github`/);
  assert.match(docs, /a file directly in `\.github\/workflows`/);
  assert.match(docs, /`\.github\/dependabot\.yml`/);
  assert.match(docs, /action file in another folder only gets a diagnostic/);
  assert.match(docs, /tooLargeSkipped/);
  assert.match(docs, /sizeLimitMessage/);
  assert.match(docs, /runs\[0\]\.invocations\[0\]\.properties/);
  const changelog = await read('CHANGELOG.md');
  assert.match(changelog, /YAML syntax error that the reader finds in a file directly in `\.github\/workflows`/);
  assert.match(changelog, /in `\.github\/dependabot\.yml` or `\.github\/dependabot\.yaml`/);
  assert.match(changelog, /unless a finding reaches the threshold or `fail-on` is none/);
  assert.match(changelog, /action files in other folders it stays a diagnostic/);
  assert.match(changelog, /link to a security relevant file that cannot be followed/);
  assert.match(changelog, /Before, it was called a link to a missing file/);
  assert.match(changelog, /some switched off settings are found for the first time/);
  assert.match(docs, /case sensitive/);
  assert.match(docs, /lowercase `\.github\/workflows`/);
});

test('the GuardDuty rule documents its metadata', async () => {
  const docs = await read('docs/rules.md');
  assert.match(docs, /## terraform\/guardduty-detector-disabled\n\nSeverity: `warning` \| CWE: CWE-778 \| Applies to: `\*\*\/\*\.tf`\n/);
});

test('the community files are present', async () => {
  for (const relative of [
    'CONTRIBUTING.md',
    'SECURITY.md',
    'LICENSE',
    '.github/workflows/ci.yml',
    '.github/ISSUE_TEMPLATE/new-rule.md',
    '.github/PULL_REQUEST_TEMPLATE.md',
    'GOOD_FIRST_ISSUES.md',
  ]) {
    const text = await read(relative);
    assert.ok(text.length > 100, `${relative} is too short`);
  }
});

test('the license is MIT', async () => {
  const license = await read('LICENSE');
  assert.match(license, /MIT License/);
  assert.match(license, /THE SOFTWARE IS PROVIDED "AS IS"/);
});

test('continuous integration runs the test suite without external services', async () => {
  const workflow = await read('.github/workflows/ci.yml');
  assert.match(workflow, /npm test|node --test/);
  assert.match(workflow, /ubuntu-latest/);
  assert.equal(workflow.includes('secrets.'), false);
});

test('GOOD_FIRST_ISSUES.md links to the open issues instead of naming rules', async () => {
  const text = await read('GOOD_FIRST_ISSUES.md');
  assert.match(text, /\/issues\?q=[^)]*good%20first%20issue/);
  assert.doesNotMatch(text, /Rule id/);
});

test('each example with a file name in docs/rules.md is reported, and its safe version is not', async (t) => {
  const EXAMPLE_RE = /^File `([^`]+)`([^\n]*):\n\n```\w*\n([\s\S]*?)```/gm;
  const sections = (await read('docs/rules.md')).replaceAll('\r\n', '\n').split(/^## /m).slice(1);
  let checked = 0;
  for (const section of sections) {
    const id = section.slice(0, section.indexOf('\n')).trim();
    const examples = [...section.matchAll(EXAMPLE_RE)];
    if (examples.length === 0) continue;
    const parts = examples.length === 2
      ? examples.map((example) => example[3])
      : examples[0][3].split(/^(?:#|\/\/) (?:finding|safe)\n/m).slice(1);
    assert.equal(parts.length, 2, `${id} has a finding and a safe version`);
    const reported = [];
    for (const part of parts) {
      // An invisible character stands in the docs as its code point.
      const text = part.replace(/<U\+([0-9A-F]{4})>/g, (_, hex) => String.fromCodePoint(Number.parseInt(hex, 16)));
      const { findings } = await scanTree(t, { [examples[0][1]]: text });
      reported.push(findings.some((finding) => finding.ruleId === id));
    }
    assert.deepEqual(reported, [true, false], id);
    checked += 1;
  }
  assert.ok(checked >= 26, `${checked} examples checked`);
});

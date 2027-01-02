import test from 'node:test';
import assert from 'node:assert/strict';
import { defineRule } from '../src/rule-api.mjs';
import { parseActionsLock } from '../src/rules/actions.mjs';
import { readWorkflow, reportWorkflowDiagnostics } from '../src/rules/workflow-steps.mjs';
import { readYamlFile } from '../src/rules/yaml-file.mjs';
import { planFixes } from '../src/fix.mjs';
import { readYaml, scalarOffset } from '../src/rules/yaml-reader.mjs';
import { byRule, scanTree } from './helpers.mjs';

const WORKFLOW = '.github/workflows/example.yml';
const HEAD = 'on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n';

test('a Unicode separator ends a comment, as it does for the GitHub runner and Docker Compose', async (t) => {
  const text = HEAD + '      # old\u2028      - uses: vendor/tool@v1\n      - run: echo ok\n';
  const result = await scanTree(t, {
    [WORKFLOW]: text,
    'compose.yml': 'services:\n  web:\n    image: alpine\n    # old\u0085    privileged: true\n',
    '.gitlab-ci.yml': 'build:\n  # old\u2029  image: alpine\n  script: echo ok\n',
  });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
  assert.equal(byRule(result, 'container/privileged-mode').length, 1);
  assert.equal(byRule(result, 'gitlab/mutable-image-tag').length, 1);
  assert.equal(readWorkflow(text).steps.length, 2);
});

test('a document cannot borrow an image from an anchor in the previous document', async (t) => {
  const text = 'spec: {inputs: {base: {default: &img alpine}}}\n---\nbuild: {image: *img}\n';
  const result = await scanTree(t, { '.gitlab-ci.yml': text });
  assert.deepEqual(byRule(result, 'gitlab/mutable-image-tag'), []);
});

test('the last anchor in source order wins, even inside another anchor of the same name', async (t) => {
  const result = await scanTree(t, {
    '.gitlab-ci.yml': 'variables: &base {BASE: &base alpine}\nbuild: {image: *base, script: echo ok}\n',
    'compose.yml': 'x-options: &flag\n  enabled: &flag true\nservices:\n  web: {image: alpine, privileged: *flag}\n',
  });
  assert.deepEqual(byRule(result, 'gitlab/mutable-image-tag').map((f) => f.line), [2]);
  assert.deepEqual(byRule(result, 'container/privileged-mode').map((f) => f.line), [4]);
});

test('a byte order mark at the start of another document is not part of its key', async (t) => {
  const text = 'spec: {inputs: {}}\n...\n\ufeff--- {build: {image: alpine, script: echo ok}}\n';
  const result = await scanTree(t, { '.gitlab-ci.yml': text });
  assert.deepEqual(byRule(result, 'gitlab/mutable-image-tag').map((f) => f.line), [3]);
  assert.equal(result.diagnostics.some((d) => d.code === 'yaml-syntax'), false);
});

test('clip and keep terminate a final block without moving its source end', () => {
  for (const style of ['|', '>', '|2+', '>+2', '|2-', '>-2']) {
    const text = HEAD + '      - run: ' + style + '\r\n          echo ok';
    const { node } = readWorkflow(text).steps[0].run;
    assert.equal(node.value, style.includes('-') ? 'echo ok' : 'echo ok\n');
    assert.equal(node.end, text.length);
    assert.equal(scalarOffset(node, 5), text.indexOf('ok'));
    if (!style.includes('-')) assert.equal(scalarOffset(node, 7), text.length);
  }
});

test('a fix cannot reuse a final block value that includes a newline', async (t) => {
  const title = '${{ github.event.pull_request.title }}';
  const text = HEAD + '      - run: echo "' + title + '"\n        env:\n          LABEL: |\n            ' + title;
  const result = await scanTree(t, { [WORKFLOW]: text });
  assert.deepEqual(planFixes(result).fixed.map((fix) => fix.name), ['PR_TITLE']);
});

test('a broken workflow file is named as not read even with template markup', async (t) => {
  const result = await scanTree(t, {
    [WORKFLOW]: 'on: push\nbroken: {{ item\n',
  });
  assert.deepEqual(result.incomplete.map((entry) => entry.code), ['security-file-unread']);
  assert.match(result.incomplete[0].message, /could not be read in full: not valid YAML/);
});

test('a mapped workflow template message does not hide a YAML syntax error', async (t) => {
  const text = [
    'name: template',
    'on: push',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: 5',
    '    steps:',
    "      - run: docker inspect --format '{{.State}}' example-image",
    'broken: [x',
    '',
  ].join('\n');
  const result = await scanTree(t, {
    'SECURITY.md': '# Policy\n',
    [WORKFLOW]: text,
  }, { config: { fileTypes: { '*.yml': 'workflow' } } });
  assert.deepEqual(result.incomplete.map((entry) => entry.code), ['security-file-unread']);
  assert.ok(result.diagnostics.some((entry) => entry.code === 'yaml-syntax' && entry.message.includes('unrendered template markup')));
  assert.ok(result.incomplete[0].message.includes('could not be read in full: not valid YAML'));
});

test('a GitHub YAML file that template markup breaks is named as not read', async (t) => {
  const yamlRule = defineRule({
    id: 'demo/read-yaml',
    title: 'Read YAML',
    severity: 'info',
    appliesTo: ['.github/workflows/*.yml', 'k8s/*.yaml'],
    check(ctx) {
      readYamlFile(ctx);
      return [];
    },
  });
  const result = await scanTree(t, {
    '.github/workflows/bad.yml': 'on: push\nbroken: {{ item\n',
    'k8s/a.yaml': 'apiVersion: v1\nbroken: {{ item\n',
  }, { rules: [yamlRule] });
  assert.deepEqual(result.incomplete.map((entry) => entry.code), ['security-file-unread']);
  assert.equal(result.diagnostics.some((entry) => entry.code === 'yaml-syntax' && entry.message.startsWith('k8s/')), false);
});

test('text behind an end marker is reported and still read', async (t) => {
  const step = 'run: echo "${{ github.event.pull_request.title }}"';
  const text = 'on: pull_request\n' + HEAD.slice(9) + '      - ' + step + '\n... {jobs: {b: {steps: [{' + step + '}]}}}\n';
  const result = await scanTree(t, { [WORKFLOW]: text });
  assert.deepEqual(byRule(result, 'actions/script-injection').map((f) => f.line), [6, 7]);
  assert.ok(result.diagnostics.some((d) => d.code === 'security-file-unread'));
  const { documents, errors } = readYaml('a: 1\n... # done\n---\nb: 2\n...\n');
  assert.deepEqual([documents.length, errors], [2, []]);
});


test('an escaped single quote is valid in double quoted YAML', async (t) => {
  const quotedRun = String.raw`      - run: "echo \'hello\'"`;
  const workflow = [
    'name: quote',
    'on: push',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: 5',
    '    steps:',
    quotedRun,
    '',
  ].join('\n');
  const model = readWorkflow(workflow);
  assert.deepEqual(model.yaml.errors, []);
  assert.equal(model.steps[0].runNodes[0].value, "echo 'hello'");
  const result = await scanTree(t, { 'SECURITY.md': '# Policy\n', '.github/workflows/quote.yml': workflow });
  assert.equal(result.complete, true);
});

test('the actions lock YAML reader accepts an escaped single quote', () => {
  const key = ".github/workflows/ci'x.yml";
  const lock = parseActionsLock([
    'version: v0.0.3',
    'workflows:',
    String.raw`  ".github/workflows/ci\'x.yml": [owner/repo@v1]`,
    'dependencies:',
    '  owner/repo@v1:',
    '    ref: v1',
    '    commit: sha1-0123456789abcdef0123456789abcdef01234567',
    '    owner_id: 1',
    '    repo_id: 2',
    '',
  ].join('\n'));
  assert.equal(lock.valid, true);
  assert.deepEqual([...lock.workflows.keys()], [key]);
});

test('workflow diagnostics are scan local and are not consumed without a diagnostic function', () => {
  const model = readWorkflow('name: [broken\n');
  const silent = { path: '.github/workflows/a.yml', text: 'name: [broken\n' };
  reportWorkflowDiagnostics(silent, model);
  const messages = [];
  const direct = {
    ...silent,
    diagnostic(code, message) { messages.push(`${code}|${message}`); },
  };
  reportWorkflowDiagnostics(direct, model);
  reportWorkflowDiagnostics(direct, model);
  assert.equal(messages.length, 2, 'direct calls outside a scan must not suppress each other');
  assert.match(messages[0], /^security-file-unread\|\.github\/workflows\/a\.yml could not be read in full: /);
});

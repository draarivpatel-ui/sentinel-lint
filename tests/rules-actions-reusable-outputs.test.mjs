import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const RULE = 'actions/expression-dataflow';
const CALLEE = '.github/workflows/info.yml';
const CALLER = '.github/workflows/use.yml';

const CALL_OUT = [
  'on:',
  '  workflow_call:',
  '    outputs:',
  '      title:',
  '        value: ${{ jobs.read.outputs.title }}',
  'permissions:',
  '  contents: read',
  'jobs:',
  '  read:',
  '    runs-on: ubuntu-latest',
  '    outputs:',
  '      title: ${{ steps.t.outputs.title }}',
  '    steps:',
  '      - id: t',
  '        env:',
  '          TITLE: ${{ github.event.pull_request.title }}',
  '        run: echo "title=$TITLE" >> "$GITHUB_OUTPUT"',
  '',
].join('\n');

const CALL_USE = [
  'on: pull_request_target',
  'permissions:',
  '  contents: read',
  'jobs:',
  '  info:',
  '    uses: ./.github/workflows/info.yml',
  '  use:',
  '    needs: info',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - run: echo "${{ needs.info.outputs.title }}"',
  '',
].join('\n');

/** A caller of info.yml with one job that uses the output `value` in a script. */
function callUseFile(expression = '${{ needs.info.outputs.value }}') {
  return [
    'on: pull_request_target',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  info:',
    '    uses: ./.github/workflows/info.yml',
    '  use:',
    '    needs: info',
    '    runs-on: ubuntu-latest',
    '    steps:',
    `      - run: echo "${expression}"`,
    '',
  ].join('\n');
}

/** One called workflow whose output `value` has this expression. */
function calleeOf(value, { inputs = null, jobs = true } = {}) {
  const lines = ['on:', '  workflow_call:'];
  if (inputs !== null) lines.push('    inputs:', inputs);
  lines.push('    outputs:', '      value:', `        value: ${value}`);
  if (!jobs) return [...lines, 'permissions: {}', ''].join('\n');
  lines.push(
    'permissions:',
    '  contents: read',
    'jobs:',
    '  read:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      title: ${{ steps.t.outputs.title }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          TITLE: ${{ github.event.pull_request.title }}',
    '        run: echo "title=$TITLE" >> "$GITHUB_OUTPUT"',
    '',
  );
  return lines.join('\n');
}

test('actions/expression-dataflow follows an output of a reusable workflow called in the same repository', async (t) => {
  const result = await scanTree(t, { [CALLEE]: CALL_OUT, [CALLER]: CALL_USE });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, CALLER);
  assert.equal(findings[0].line, 11);
  assert.match(findings[0].message, /needs\.info\.outputs\.title/);
  assert.match(findings[0].message, /line 4 of \.github\/workflows\/info\.yml/);
  const related = findings[0].related;
  assert.ok(related.some((entry) => entry.kind === 'actions/env-assignment' && entry.file === CALLEE && entry.line === 16));
  assert.ok(related.some((entry) => entry.kind === 'actions/output-write' && entry.file === CALLEE && entry.line === 17));
  assert.ok(related.some((entry) => entry.kind === 'actions/job-output' && entry.file === CALLEE && entry.line === 12));
  assert.ok(related.some((entry) => entry.kind === 'actions/workflow-output' && entry.file === CALLEE && entry.line === 4));
  assert.equal(byRule(result, 'actions/script-injection').length, 0);

  // The same output in env of a later step of the caller.
  const throughEnv = [
    'on: pull_request_target',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  info:',
    '    uses: ./.github/workflows/info.yml',
    '  use:',
    '    needs: info',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          T: ${{ needs.info.outputs.title }}',
    '        run: echo $T',
    '',
  ].join('\n');
  const envFindings = byRule(await scanTree(t, { [CALLEE]: CALL_OUT, [CALLER]: throughEnv }), RULE);
  assert.equal(envFindings.length, 1);
  assert.equal(envFindings[0].file, CALLER);
  assert.equal(envFindings[0].line, 13);
  assert.match(envFindings[0].message, /line 4 of \.github\/workflows\/info\.yml/);
});

test('actions/expression-dataflow reads the value of a workflow_call output with the expression reader', async (t) => {
  const reported = [
    '${{ jobs.read.outputs.title }}',
    "${{ jobs.read.outputs.title || 'none' }}",
    "${{ format('{0}', jobs.read.outputs.title) }}",
  ];
  for (const value of reported) {
    const tree = { [CALLEE]: calleeOf(value), [CALLER]: callUseFile() };
    const findings = byRule(await scanTree(t, tree), RULE);
    assert.equal(findings.length, 1, value);
    assert.equal(findings[0].file, CALLER, value);
    assert.match(findings[0].message, /needs\.info\.outputs\.value/, value);
    assert.match(findings[0].message, /line 4 of \.github\/workflows\/info\.yml/, value);
  }

  const quiet = ['${{ vars.DEPLOY_ENV }}', '${{ jobs.read.outputs.missing }}', '${{ github.sha }}'];
  for (const value of quiet) {
    const tree = { [CALLEE]: calleeOf(value), [CALLER]: callUseFile() };
    assert.equal(byRule(await scanTree(t, tree), RULE).length, 0, value);
  }

  // A value that needs no job.
  const directTree = { [CALLEE]: calleeOf('${{ github.event.pull_request.title }}', { jobs: false }), [CALLER]: callUseFile() };
  const directFindings = byRule(await scanTree(t, directTree), RULE);
  assert.equal(directFindings.length, 1);
  assert.match(directFindings[0].message, /line 4 of \.github\/workflows\/info\.yml/);

  // An output that only reads an input stays quiet. A part that is surely untrusted is reported.
  const inputs = '      value:\n        type: string';
  const onlyInput = { [CALLEE]: calleeOf('${{ inputs.value }}', { inputs }), [CALLER]: callUseFile() };
  assert.equal(byRule(await scanTree(t, onlyInput), RULE).length, 0);
  const mixed = { [CALLEE]: calleeOf("${{ format('{0}{1}', inputs.value, github.event.pull_request.title) }}", { inputs }), [CALLER]: callUseFile() };
  assert.equal(byRule(await scanTree(t, mixed), RULE).length, 1);
  const second = { [CALLEE]: calleeOf('${{ inputs.value }}${{ github.event.pull_request.title }}', { inputs }), [CALLER]: callUseFile() };
  assert.equal(byRule(await scanTree(t, second), RULE).length, 1);
});

test('actions/expression-dataflow follows a job output that holds event text in a reusable workflow', async (t) => {
  const callee = [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      value:',
    '        value: ${{ jobs.read.outputs.t }}',
    'permissions: {}',
    'jobs:',
    '  read:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      t: ${{ github.event.pull_request.title }}',
    '    steps:',
    '      - run: echo ok',
    '',
  ].join('\n');
  const findings = byRule(await scanTree(t, { [CALLEE]: callee, [CALLER]: callUseFile() }), RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, CALLER);
  assert.match(findings[0].message, /needs\.info\.outputs\.value/);
  assert.match(findings[0].message, /github\.event\.pull_request\.title/);
});

test('actions/expression-dataflow keeps the outputs of two calls and of similar job names apart', async (t) => {
  const callee = [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      title:',
    '        value: ${{ jobs.read.outputs.title }}',
    '      fixed:',
    '        value: ${{ jobs.reader.outputs.title }}',
    '      body:',
    '        value: ${{ jobs.reader2.outputs.body }}',
    'permissions: {}',
    'jobs:',
    '  read:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      title: ${{ steps.t.outputs.title }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          T: ${{ github.event.pull_request.title }}',
    '        run: echo "title=$T" >> "$GITHUB_OUTPUT"',
    '  reader:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      title: ${{ steps.t.outputs.title }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          T: ${{ github.sha }}',
    '        run: echo "title=$T" >> "$GITHUB_OUTPUT"',
    '  reader2:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      body: ${{ steps.t.outputs.body }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.body }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '',
  ].join('\n');
  const caller = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  info:',
    '    uses: ./.github/workflows/info.yml',
    '  other:',
    '    uses: ./.github/workflows/info.yml',
    '  use:',
    '    needs: [info, other]',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: |',
    '          echo "${{ needs.info.outputs.title }}"',
    '          echo "${{ needs.info.outputs.fixed }}"',
    '          echo "${{ needs.info.outputs.body }}"',
    '          echo "${{ needs.other.outputs.title }}"',
    '          echo "${{ needs.info.outputs.none }}"',
    '',
  ].join('\n');
  const findings = byRule(await scanTree(t, { [CALLEE]: callee, [CALLER]: caller }), RULE);
  assert.deepEqual(findings.map((finding) => [finding.line, /needs\.[a-z]+\.outputs\.[a-z]+/.exec(finding.message)[0]]), [
    [13, 'needs.info.outputs.title'],
    [15, 'needs.info.outputs.body'],
    [16, 'needs.other.outputs.title'],
  ]);
  assert.match(findings[0].message, /github\.event\.pull_request\.title/);
  assert.match(findings[1].message, /github\.event\.pull_request\.body/);

  const notNeeded = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  info:',
    '    uses: ./.github/workflows/info.yml',
    '  info_more:',
    '    uses: ./.github/workflows/info.yml',
    '  use:',
    '    needs: info_more',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.info.outputs.title }}"',
    '',
  ].join('\n');
  assert.equal(byRule(await scanTree(t, { [CALLEE]: callee, [CALLER]: notNeeded }), RULE).length, 0);
});

test('actions/expression-dataflow follows calls up to ten levels and says when the limit is reached', async (t) => {
  const caller = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  first:',
    '    uses: ./.github/workflows/w1.yml',
    '  use:',
    '    needs: first',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.first.outputs.value }}"',
    '',
  ].join('\n');
  const last = [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      value:',
    '        value: ${{ github.event.pull_request.title }}',
    'permissions: {}',
    '',
  ].join('\n');
  const forward = (next) => [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      value:',
    '        value: ${{ jobs.out.outputs.value }}',
    'permissions: {}',
    'jobs:',
    '  next:',
    `    uses: ./.github/workflows/${next}.yml`,
    '  out:',
    '    needs: next',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      value: ${{ needs.next.outputs.value }}',
    '    steps:',
    '      - run: echo ok',
    '',
  ].join('\n');
  const chain = (count) => {
    const tree = { [CALLER]: caller };
    for (let index = 1; index <= count; index += 1) {
      tree[`.github/workflows/w${index}.yml`] = index === count ? last : forward(`w${index + 1}`);
    }
    return tree;
  };

  // The calling workflow and nine called ones.
  const ok = await scanTree(t, chain(9));
  const findings = byRule(ok, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, CALLER);
  assert.match(findings[0].message, /line 4 of \.github\/workflows\/w1\.yml/);
  assert.equal(ok.diagnostics.some((entry) => entry.code === 'workflow-call-depth-limit'), false);

  // One level too many.
  const deep = await scanTree(t, chain(10));
  assert.equal(byRule(deep, RULE).length, 0);
  assert.equal(deep.diagnostics.filter((entry) => entry.code === 'workflow-call-depth-limit').length, 1);
});

test('actions/expression-dataflow stops at a circle of reusable workflows with one diagnostic', async (t) => {
  const callOther = (other) => [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      value:',
    '        value: ${{ jobs.out.outputs.value }}',
    'permissions: {}',
    'jobs:',
    '  next:',
    `    uses: ./.github/workflows/${other}.yml`,
    '  out:',
    '    needs: next',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      value: ${{ needs.next.outputs.value }}',
    '    steps:',
    '      - run: echo ok',
    '',
  ].join('\n');
  const caller = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  one:',
    '    uses: ./.github/workflows/a.yml',
    '  two:',
    '    uses: ./.github/workflows/a.yml',
    '  use:',
    '    needs: [one, two]',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.one.outputs.value }}"',
    '',
  ].join('\n');
  const result = await scanTree(t, {
    '.github/workflows/a.yml': callOther('b'),
    '.github/workflows/b.yml': callOther('a'),
    [CALLER]: caller,
  });
  assert.equal(byRule(result, RULE).length, 0);
  const circles = result.diagnostics.filter((entry) => entry.code === 'workflow-call-circle');
  assert.equal(circles.length, 1);
  assert.match(circles[0].message, /\.github\/workflows\/a\.yml, \.github\/workflows\/b\.yml/);
});

test('actions/expression-dataflow stays quiet for a called workflow that was not read, and for other repositories', async (t) => {
  const missing = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  ext:',
    '    uses: ./.github/workflows/missing.yml',
    '  other:',
    '    uses: other/repo/.github/workflows/info.yml@main',
    '  use:',
    '    needs: [ext, other]',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.ext.outputs.title }} ${{ needs.other.outputs.title }}"',
    '',
  ].join('\n');
  const gone = await scanTree(t, { [CALLER]: missing });
  assert.equal(byRule(gone, RULE).length, 0);
  assert.equal(gone.diagnostics.some((entry) => entry.code.startsWith('workflow-call-')), false);

  // A called workflow above maxFileSize is already reported once by the walk.
  const large = [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      title:',
    '        description: ' + 'x'.repeat(3000),
    '        value: ${{ github.event.pull_request.title }}',
    'permissions: {}',
    '',
  ].join('\n');
  const tooLarge = await scanTree(t, { [CALLEE]: large, [CALLER]: CALL_USE }, { config: { maxFileSize: 2000 } });
  assert.equal(byRule(tooLarge, RULE).length, 0);
  assert.equal(tooLarge.diagnostics.filter((entry) => entry.code === 'security-file-too-large').length, 1);
  assert.equal(tooLarge.diagnostics.some((entry) => entry.code.startsWith('workflow-call-')), false);
});

test('actions/expression-dataflow follows a call that only the workflow_call outputs of its caller read', async (t) => {
  const mid = [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      value:',
    '        value: ${{ jobs.inner.outputs.value }}',
    'permissions: {}',
    'jobs:',
    '  inner:',
    '    uses: ./.github/workflows/info.yml',
    '',
  ].join('\n');
  const caller = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  mid:',
    '    uses: ./.github/workflows/mid.yml',
    '  use:',
    '    needs: mid',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.mid.outputs.value }}"',
    '',
  ].join('\n');
  const untrusted = { '.github/workflows/mid.yml': mid, [CALLER]: caller, [CALLEE]: calleeOf('${{ github.event.pull_request.title }}', { jobs: false }) };
  const findings = byRule(await scanTree(t, untrusted), RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, CALLER);
  assert.equal(findings[0].line, 10);
  assert.match(findings[0].message, /needs\.mid\.outputs\.value/);
  assert.match(findings[0].message, /line 4 of \.github\/workflows\/mid\.yml/);

  // A fixed value from the inner call stays quiet.
  const fixed = { '.github/workflows/mid.yml': mid, [CALLER]: caller, [CALLEE]: calleeOf('${{ github.sha }}', { jobs: false }) };
  const quiet = await scanTree(t, fixed);
  assert.equal(byRule(quiet, RULE).length, 0);
  assert.equal(quiet.diagnostics.length, 0);
});
test('actions/expression-dataflow keeps the depth limit for a caller named before and after the called files', async (t) => {
  const last = [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      value:',
    '        value: ${{ github.event.pull_request.title }}',
    'permissions: {}',
    '',
  ].join('\n');
  const forward = (next) => [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      value:',
    '        value: ${{ jobs.out.outputs.value }}',
    'permissions: {}',
    'jobs:',
    '  next:',
    `    uses: ./.github/workflows/${next}.yml`,
    '  out:',
    '    needs: next',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      value: ${{ needs.next.outputs.value }}',
    '    steps:',
    '      - run: echo ok',
    '',
  ].join('\n');
  const files = {};
  for (let index = 1; index <= 10; index += 1) {
    files[`.github/workflows/w${index}.yml`] = index === 10 ? last : forward(`w${index + 1}`);
  }
  for (const callerPath of ['.github/workflows/aaa.yml', '.github/workflows/zzz.yml']) {
    const caller = [
      'on: pull_request_target',
      'permissions: {}',
      'jobs:',
      '  first:',
      '    uses: ./.github/workflows/w1.yml',
      '  use:',
      '    needs: first',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: echo "${{ needs.first.outputs.value }}"',
      '',
    ].join('\n');
    const result = await scanTree(t, { ...files, [callerPath]: caller });
    assert.equal(byRule(result, RULE).length, 0);
    assert.equal(result.diagnostics.filter((entry) => entry.code === 'workflow-call-depth-limit').length, 1);
    assert.equal(result.diagnostics.some((entry) => entry.code === 'workflow-call-circle'), false);
  }
});

test('actions/expression-dataflow keeps the outputs when many calls lead to the same deep workflow', async (t) => {
  const last = [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      value:',
    '        value: ${{ github.event.pull_request.title }}',
    'permissions: {}',
    '',
  ].join('\n');
  const forward = (next) => [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      value:',
    '        value: ${{ jobs.out.outputs.value }}',
    'permissions: {}',
    'jobs:',
    '  next:',
    `    uses: ./.github/workflows/${next}.yml`,
    '  out:',
    '    needs: next',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      value: ${{ needs.next.outputs.value }}',
    '    steps:',
    '      - run: echo ok',
    '',
  ].join('\n');
  const caller = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    uses: ./.github/workflows/a.yml',
    '  b:',
    '    uses: ./.github/workflows/b.yml',
    '  c:',
    '    uses: ./.github/workflows/c.yml',
    '  use:',
    '    needs: [a, b, c]',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.a.outputs.value }}"',
    '      - run: echo "${{ needs.b.outputs.value }}"',
    '      - run: echo "${{ needs.c.outputs.value }}"',
    '',
  ].join('\n');
  const result = await scanTree(t, {
    '.github/workflows/last.yml': last,
    '.github/workflows/mid.yml': forward('last'),
    '.github/workflows/a.yml': forward('mid'),
    '.github/workflows/b.yml': forward('mid'),
    '.github/workflows/c.yml': forward('mid'),
    [CALLER]: caller,
  });
  assert.equal(byRule(result, RULE).length, 3);
  assert.equal(result.diagnostics.length, 0);
});

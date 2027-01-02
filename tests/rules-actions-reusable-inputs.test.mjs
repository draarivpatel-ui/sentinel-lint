import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const RULE = 'actions/expression-dataflow';
const CALLEE = '.github/workflows/info.yml';
const CALLER = '.github/workflows/use.yml';

/** A called workflow whose output `title` comes from the input `value` through a job. */
const CALLEE_THROUGH_JOB = [
  'on:',
  '  workflow_call:',
  '    inputs:',
  '      value:',
  '        type: string',
  '    outputs:',
  '      title:',
  '        value: ${{ jobs.read.outputs.title }}',
  'permissions: {}',
  'jobs:',
  '  read:',
  '    runs-on: ubuntu-latest',
  '    outputs:',
  '      title: ${{ steps.t.outputs.title }}',
  '    steps:',
  '      - id: t',
  '        env:',
  '          TITLE: ${{ inputs.value }}',
  '        run: echo "title=$TITLE" >> "$GITHUB_OUTPUT"',
  '',
].join('\n');

/** A caller of info.yml that passes `withLine` to the input `value`. */
function callerWith(withLine) {
  const lines = [
    'on: pull_request_target',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  info:',
    '    uses: ./.github/workflows/info.yml',
  ];
  if (withLine !== null) lines.push('    with:', `      ${withLine}`);
  lines.push(
    '  use:',
    '    needs: info',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.info.outputs.title }}"',
    '',
  );
  return lines.join('\n');
}

/** One called workflow whose output `value` has this expression. */
function calleeOf(value) {
  return [
    'on:',
    '  workflow_call:',
    '    inputs:',
    '      name:',
    '        type: string',
    '    outputs:',
    '      value:',
    `        value: ${value}`,
    'permissions: {}',
    '',
  ].join('\n');
}

/** A caller of calleeOf that passes `withLine` to the input `name`. */
function callerOf(expression, withLine) {
  return [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  info:',
    '    uses: ./.github/workflows/info.yml',
    '    with:',
    `      ${withLine}`,
    '  use:',
    '    needs: info',
    '    runs-on: ubuntu-latest',
    '    steps:',
    `      - run: echo "${expression}"`,
    '',
  ].join('\n');
}

test('actions/expression-dataflow follows an input that comes back as an output of a reusable workflow', async (t) => {
  const result = await scanTree(t, {
    [CALLEE]: CALLEE_THROUGH_JOB,
    [CALLER]: callerWith('value: ${{ github.event.pull_request.title }}'),
  });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, CALLER);
  assert.equal(findings[0].line, 13);
  assert.match(findings[0].message, /needs\.info\.outputs\.title/);
  assert.match(findings[0].message, /line 7 of \.github\/workflows\/info\.yml/);
  const related = findings[0].related;
  assert.ok(related.some((entry) => entry.kind === 'actions/workflow-output' && entry.file === CALLEE && entry.line === 7));
  assert.ok(related.some((entry) => entry.kind === 'actions/env-assignment' && entry.file === CALLEE && entry.line === 18));
  assert.equal(byRule(result, 'actions/script-injection').length, 0);

  // A fixed value, a fixed context and no value at all keep it quiet.
  for (const withLine of [null, 'value: fixed', 'value: ${{ github.sha }}', "value: ${{ 'fixed' }}"]) {
    const quiet = await scanTree(t, { [CALLEE]: CALLEE_THROUGH_JOB, [CALLER]: callerWith(withLine) });
    assert.equal(byRule(quiet, RULE).length, 0, String(withLine));
  }
});

test('actions/expression-dataflow reads an input in a workflow_call output with the expression reader', async (t) => {
  const untrusted = [
    ['${{ inputs.name }}', 'name: ${{ github.event.pull_request.title }}'],
    ["${{ format('{0}', inputs.name) }}", 'name: ${{ github.event.issue.title }}'],
    ["${{ inputs.name || 'none' }}", 'name: ${{ github.event.pull_request.body }}'],
  ];
  for (const [value, withLine] of untrusted) {
    const tree = { [CALLEE]: calleeOf(value), [CALLER]: callerOf('${{ needs.info.outputs.value }}', withLine) };
    const findings = byRule(await scanTree(t, tree), RULE);
    assert.equal(findings.length, 1, value);
    assert.equal(findings[0].file, CALLER, value);
    assert.match(findings[0].message, /needs\.info\.outputs\.value/, value);
    assert.match(findings[0].message, /line 7 of \.github\/workflows\/info\.yml/, value);
  }

  const fixed = 'name: fixed';
  for (const value of ['${{ inputs.name }}', "${{ format('{0}', inputs.name) }}", '${{ inputs.name || \'none\' }}']) {
    const tree = { [CALLEE]: calleeOf(value), [CALLER]: callerOf('${{ needs.info.outputs.value }}', fixed) };
    assert.equal(byRule(await scanTree(t, tree), RULE).length, 0, value);
  }

  // A fixed output stays quiet even when the call passes untrusted text.
  const fixedTree = {
    [CALLEE]: calleeOf("${{ 'fixed' }}"),
    [CALLER]: callerOf('${{ needs.info.outputs.value }}', 'name: ${{ github.event.pull_request.title }}'),
  };
  assert.equal(byRule(await scanTree(t, fixedTree), RULE).length, 0);

  // Untrusted text in the same output is reported also when the input is fixed.
  const mixed = {
    [CALLEE]: calleeOf("${{ format('{0}{1}', inputs.name, github.event.pull_request.title) }}"),
    [CALLER]: callerOf('${{ needs.info.outputs.value }}', fixed),
  };
  assert.equal(byRule(await scanTree(t, mixed), RULE).length, 1);
});

test('actions/expression-dataflow follows an input through a chain of reusable workflows', async (t) => {
  const middle = [
    'on:',
    '  workflow_call:',
    '    inputs:',
    '      value:',
    '        type: string',
    '    outputs:',
    '      result:',
    '        value: ${{ jobs.out.outputs.value }}',
    'permissions: {}',
    'jobs:',
    '  next:',
    '    uses: ./.github/workflows/last.yml',
    '    with:',
    '      name: ${{ inputs.value }}',
    '  out:',
    '    needs: next',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      value: ${{ needs.next.outputs.value }}',
    '    steps:',
    '      - run: echo ok',
    '',
  ].join('\n');
  const last = calleeOf('${{ inputs.name }}');
  const caller = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  first:',
    '    uses: ./.github/workflows/middle.yml',
    '    with:',
    '      value: ${{ github.event.pull_request.title }}',
    '  use:',
    '    needs: first',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.first.outputs.result }}"',
    '',
  ].join('\n');
  const tree = { [CALLER]: caller, '.github/workflows/middle.yml': middle, '.github/workflows/last.yml': last };
  const findings = byRule(await scanTree(t, tree), RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, CALLER);
  assert.equal(findings[0].line, 12);
  assert.match(findings[0].message, /needs\.first\.outputs\.result/);
  assert.match(findings[0].message, /line 7 of \.github\/workflows\/middle\.yml/);

  const fixedCaller = caller.replace('${{ github.event.pull_request.title }}', 'fixed');
  assert.equal(byRule(await scanTree(t, { ...tree, [CALLER]: fixedCaller }), RULE).length, 0);
});

test('actions/expression-dataflow judges each call and each input of a reusable workflow on its own', async (t) => {
  const callee = [
    'on:',
    '  workflow_call:',
    '    inputs:',
    '      value:',
    '        type: string',
    '      other:',
    '        type: string',
    '    outputs:',
    '      fromValue:',
    '        value: ${{ inputs.value }}',
    '      fromOther:',
    '        value: ${{ inputs.other }}',
    '      fromAny:',
    '        value: ${{ toJSON(inputs) }}',
    'permissions: {}',
    '',
  ].join('\n');
  const caller = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  fixed:',
    '    uses: ./.github/workflows/info.yml',
    '    with:',
    '      value: fixed',
    '      other: fixed',
    '  tainted:',
    '    uses: ./.github/workflows/info.yml',
    '    with:',
    '      value: ${{ github.event.pull_request.title }}',
    '      other: fixed',
    '  use:',
    '    needs: [fixed, tainted]',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: |',
    '          echo "${{ needs.fixed.outputs.fromValue }}"',
    '          echo "${{ needs.tainted.outputs.fromValue }}"',
    '          echo "${{ needs.tainted.outputs.fromOther }}"',
    '          echo "${{ needs.tainted.outputs.fromAny }}"',
    '',
  ].join('\n');
  const findings = byRule(await scanTree(t, { [CALLEE]: callee, [CALLER]: caller }), RULE);
  assert.deepEqual(findings.map((finding) => finding.line), [20, 22]);
  assert.match(findings[0].message, /needs\.tainted\.outputs\.fromValue/);
  assert.match(findings[1].message, /needs\.tainted\.outputs\.fromAny/);
});

test('actions/expression-dataflow stays quiet for inputs of a missing workflow, another repository or a circle', async (t) => {
  const missing = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  ext:',
    '    uses: ./.github/workflows/missing.yml',
    '    with:',
    '      value: ${{ github.event.pull_request.title }}',
    '  other:',
    '    uses: other/repo/.github/workflows/info.yml@main',
    '    with:',
    '      value: ${{ github.event.pull_request.title }}',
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

  const circle = (other) => [
    'on:',
    '  workflow_call:',
    '    inputs:',
    '      value:',
    '        type: string',
    '    outputs:',
    '      result:',
    '        value: ${{ jobs.out.outputs.value }}',
    'permissions: {}',
    'jobs:',
    '  next:',
    `    uses: ./.github/workflows/${other}.yml`,
    '    with:',
    '      value: ${{ inputs.value }}',
    '  out:',
    '    needs: next',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      value: ${{ needs.next.outputs.result }}',
    '    steps:',
    '      - run: echo ok',
    '',
  ].join('\n');
  const caller = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  first:',
    '    uses: ./.github/workflows/a.yml',
    '    with:',
    '      value: ${{ github.event.pull_request.title }}',
    '  use:',
    '    needs: first',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.first.outputs.result }}"',
    '',
  ].join('\n');
  const looped = await scanTree(t, {
    '.github/workflows/a.yml': circle('b'),
    '.github/workflows/b.yml': circle('a'),
    [CALLER]: caller,
  });
  assert.equal(byRule(looped, RULE).length, 0);
  assert.equal(looped.diagnostics.filter((entry) => entry.code === 'workflow-call-circle').length, 1);
});

test('actions/expression-dataflow follows the default of an input that the call leaves out', async (t) => {
  const callee = [
    'on:',
    '  workflow_call:',
    '    inputs:',
    '      value:',
    '        type: string',
    '        default: ${{ github.event.pull_request.title }}',
    '    outputs:',
    '      value:',
    '        value: ${{ inputs.value }}',
    'permissions: {}',
    '',
  ].join('\n');
  const caller = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  info:',
    '    uses: ./.github/workflows/info.yml',
    '  use:',
    '    needs: info',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.info.outputs.value }}"',
    '',
  ].join('\n');
  const findings = byRule(await scanTree(t, { [CALLEE]: callee, [CALLER]: caller }), RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, CALLER);
  assert.equal(findings[0].line, 10);
  assert.match(findings[0].message, /needs\.info\.outputs\.value/);
  assert.match(findings[0].message, /line 8 of \.github\/workflows\/info\.yml/);

  // A value passed by the call replaces the default, so a fixed value stays quiet.
  const fixed = caller.replace('    uses: ./.github/workflows/info.yml', '    uses: ./.github/workflows/info.yml\n    with:\n      value: fixed');
  assert.equal(byRule(await scanTree(t, { [CALLEE]: callee, [CALLER]: fixed }), RULE).length, 0);
});

test('actions/expression-dataflow follows github.event.inputs in a called workflow from a workflow_dispatch caller', async (t) => {
  const callee = [
    'on:',
    '  workflow_call:',
    '    outputs:',
    '      value:',
    '        value: ${{ github.event.inputs.title }}',
    'permissions: {}',
    '',
  ].join('\n');
  const caller = [
    'on:',
    '  workflow_dispatch:',
    '    inputs:',
    '      title:',
    '        type: string',
    'permissions: {}',
    'jobs:',
    '  info:',
    '    uses: ./.github/workflows/info.yml',
    '  use:',
    '    needs: info',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ needs.info.outputs.value }}"',
    '',
  ].join('\n');
  const findings = byRule(await scanTree(t, { [CALLEE]: callee, [CALLER]: caller }), RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, CALLER);
  assert.equal(findings[0].line, 14);
  assert.equal(findings[0].severity, 'warning');
  assert.match(findings[0].message, /needs\.info\.outputs\.value/);
  assert.match(findings[0].message, /line 4 of \.github\/workflows\/info\.yml/);

  // A caller that does not run on workflow_dispatch has no event inputs.
  const push = caller.replace('on:\n  workflow_dispatch:\n    inputs:\n      title:\n        type: string', 'on: pull_request_target');
  assert.equal(byRule(await scanTree(t, { [CALLEE]: callee, [CALLER]: push }), RULE).length, 0);
});

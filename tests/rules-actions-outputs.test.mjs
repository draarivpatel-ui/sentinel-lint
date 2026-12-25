import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const WORKFLOW = '.github/workflows/outputs.yml';
const RULE = 'actions/expression-dataflow';

test('actions/expression-dataflow reports untrusted step output interpolated in a later step', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  run:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '      - run: echo ${{ steps.t.outputs.body }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 11);
  assert.match(findings[0].message, /steps\.t\.outputs\.body/);
  assert.equal(byRule(result, 'actions/script-injection').length, 0);

  const kinds = findings[0].related.map((entry) => entry.kind);
  assert.ok(kinds.includes('actions/env-assignment'));
  assert.ok(kinds.includes('actions/output-write'));
  assert.ok(kinds.includes('actions/unsafe-use'));
  assert.equal(findings[0].related.find((entry) => entry.kind === 'actions/env-assignment').line, 9);
  assert.equal(findings[0].related.find((entry) => entry.kind === 'actions/output-write').line, 10);
});

test('actions/expression-dataflow reports untrusted value forwarded through job outputs and needs', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  prepare:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      body: ${{ steps.t.outputs.body }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '  use:',
    '    needs: prepare',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo ${{ needs.prepare.outputs.body }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 17);
  assert.match(findings[0].message, /needs\.prepare\.outputs\.body/);

  const kinds = findings[0].related.map((entry) => entry.kind);
  assert.ok(kinds.includes('actions/env-assignment'));
  assert.ok(kinds.includes('actions/output-write'));
  assert.ok(kinds.includes('actions/job-output'));
  assert.ok(kinds.includes('actions/unsafe-use'));
  assert.equal(findings[0].related.find((entry) => entry.kind === 'actions/job-output').line, 7);
});

test('actions/expression-dataflow follows output through consumer env and distinguishes quoted vs unquoted', async (t) => {
  const makeYaml = (consumerRun) => [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      title: ${{ steps.t.outputs.title }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          T: ${{ github.event.pull_request.title }}',
    '        run: echo "title=$T" >> "$GITHUB_OUTPUT"',
    '  b:',
    '    needs: [a]',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          C: ${{ needs.a.outputs.title }}',
    `        run: ${consumerRun}`,
    '',
  ].join('\n');

  const bad = await scanTree(t, { [WORKFLOW]: makeYaml('echo $C') });
  const badFindings = byRule(bad, RULE);
  assert.equal(badFindings.length, 1);
  assert.equal(badFindings[0].line, 19);
  assert.ok(badFindings[0].related.some((entry) => entry.kind === 'actions/output-write'));
  assert.ok(badFindings[0].related.some((entry) => entry.kind === 'actions/job-output'));
  assert.ok(badFindings[0].related.some((entry) => entry.kind === 'actions/env-assignment' && entry.line === 11));
  assert.ok(badFindings[0].related.some((entry) => entry.kind === 'actions/env-assignment' && entry.line === 18));

  const clean = await scanTree(t, { [WORKFLOW]: makeYaml('echo "$C"') });
  assert.equal(byRule(clean, RULE).length, 0);
});

test('actions/expression-dataflow handles printf, local copies, unquoted/braced targets and bracket syntax', async (t) => {
  const scripts = [
    'printf \'body=%s\\n\' "$B" >> "$GITHUB_OUTPUT"',
    'printf \'%s=%s\\n\' body "$B" >> "$GITHUB_OUTPUT"',
    'X="$B"\necho "body=$X" >> "$GITHUB_OUTPUT"',
    'echo "body=$B" >> $GITHUB_OUTPUT',
    'echo "body=$B" > ${GITHUB_OUTPUT}',
  ];

  for (const script of scripts) {
    const yaml = [
      'on: pull_request',
      'permissions: {}',
      'jobs:',
      '  a:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - id: t',
      '        env:',
      '          B: ${{ github.event.pull_request.title }}',
      '        run: |',
      ...script.split('\n').map((line) => `          ${line}`),
      "      - run: echo ${{ steps['T'].outputs['Body'] }}",
      '',
    ].join('\n');

    const result = await scanTree(t, { [WORKFLOW]: yaml });
    assert.equal(byRule(result, RULE).length, 1, script);
  }
});

test('actions/expression-dataflow follows multi-step and multi-job output chains out of order', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  consume:',
    '    needs: middle',
    '    runs-on: ubuntu-latest',
    '    steps:',
    "      - run: echo ${{ needs['Middle'].outputs['Title'] }}",
    '  middle:',
    '    needs: first',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      title: ${{ steps.fwd.outputs.title }}',
    '    steps:',
    '      - id: fwd',
    '        env:',
    '          M: ${{ needs.first.outputs.title }}',
    '        run: echo "title=$M" >> "$GITHUB_OUTPUT"',
    '  first:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      title: ${{ steps.t.outputs.title }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          T: ${{ github.event.pull_request.title }}',
    '        run: echo "title=$T" >> "$GITHUB_OUTPUT"',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 8);
});

test('actions/expression-dataflow tracks direct untrusted expression written to GITHUB_OUTPUT without double-counting', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        run: echo "title=${{ github.event.pull_request.title }}" >> "$GITHUB_OUTPUT"',
    '      - run: echo ${{ steps.t.outputs.title }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(byRule(result, 'actions/script-injection').length, 1);
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 9);
  assert.ok(findings[0].related.some((entry) => entry.kind === 'actions/untrusted-input'));
  assert.ok(findings[0].related.some((entry) => entry.kind === 'actions/output-write'));
});

test('actions/expression-dataflow keeps constants, SHAs, safe siblings and boolean checks clean', async (t) => {
  const cleanYaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      sha: ${{ steps.s.outputs.sha }}',
    '      const: ${{ steps.s.outputs.const }}',
    '      gitsha: ${{ steps.s.outputs.gitsha }}',
    '    steps:',
    '      - id: s',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          echo "const=hello" >> "$GITHUB_OUTPUT"',
    '          echo "sha=${{ github.sha }}" >> "$GITHUB_OUTPUT"',
    '          echo "gitsha=$(git rev-parse HEAD)" >> "$GITHUB_OUTPUT"',
    '          printf \'pconst=%s\\n\' "fixed" >> "$GITHUB_OUTPUT"',
    '          echo "bad=$B" >> "$GITHUB_OUTPUT"',
    '          echo "other=$B" >> /tmp/not-output',
    "          echo \"quoted=$B\" >> '$GITHUB_OUTPUT'",
    '          # echo "commented=$B" >> "$GITHUB_OUTPUT"',
    '          X="$B"',
    '          X="safe"',
    '          echo "reset=$X" >> "$GITHUB_OUTPUT"',
    '          echo "flag=${{ contains(github.event.pull_request.title, \'x\') }}" >> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          echo ${{ steps.s.outputs.const }}',
    '          echo ${{ steps.s.outputs.sha }}',
    '          echo ${{ steps.s.outputs.gitsha }}',
    '          echo ${{ steps.s.outputs.pconst }}',
    '          echo ${{ steps.s.outputs.other }}',
    '          echo ${{ steps.s.outputs.quoted }}',
    '          echo ${{ steps.s.outputs.commented }}',
    '          echo ${{ steps.s.outputs.reset }}',
    '          echo ${{ steps.s.outputs.flag }}',
    "          echo ${{ contains(steps.s.outputs.bad, 'x') }}",
    "          echo ${{ steps.s.outputs.bad == 'ok' }}",
    '  b:',
    '    needs: a',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: |',
    '          echo ${{ needs.a.outputs.sha }}',
    '          echo ${{ needs.a.outputs.const }}',
    '          echo ${{ needs.a.outputs.gitsha }}',
    '  unrelated:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo ${{ needs.a.outputs.bad }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: cleanYaml });
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/expression-dataflow terminates cleanly on circular needs graphs', async (t) => {
  const pureCycle = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    needs: b',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      x: ${{ needs.b.outputs.y }}',
    '    steps:',
    '      - run: echo ${{ needs.b.outputs.y }}',
    '  b:',
    '    needs: a',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      y: ${{ needs.a.outputs.x }}',
    '    steps:',
    '      - run: echo ${{ needs.a.outputs.x }}',
    '',
  ].join('\n');

  const pureResult = await scanTree(t, { [WORKFLOW]: pureCycle });
  assert.equal(byRule(pureResult, RULE).length, 0);

  const taintedCycle = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    needs: b',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      x: ${{ steps.t.outputs.x }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          T: ${{ github.event.pull_request.title }}',
    '        run: echo "x=$T" >> "$GITHUB_OUTPUT"',
    '      - run: echo ${{ needs.b.outputs.y }}',
    '  b:',
    '    needs: a',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      y: ${{ needs.a.outputs.x }}',
    '    steps:',
    '      - run: echo ok',
    '',
  ].join('\n');

  const taintedResult = await scanTree(t, { [WORKFLOW]: taintedCycle });
  const findings = byRule(taintedResult, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 14);
});

test('actions/expression-dataflow ignores documented uncovered GITHUB_OUTPUT write forms and single-line comments', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          T: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          echo "direct=$T" >> "$GITHUB_OUTPUT"',
    '          cat <<EOF >> "$GITHUB_OUTPUT"',
    '          heredoc=$T',
    '          EOF',
    '          { echo "grouped=$T"; } >> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          # echo ${{ steps.t.outputs.direct }}',
    '          echo ${{ steps.t.outputs.heredoc }}',
    '          echo ${{ steps.t.outputs.grouped }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/expression-dataflow reports multiline tainted output even inside a comment line', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          # echo ${{ steps.t.outputs.body }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(byRule(result, RULE).length, 1);
});

test('actions/expression-dataflow follows step outputs in composite actions and is deterministic', async (t) => {
  const action = [
    'name: demo',
    'runs:',
    '  using: composite',
    '  steps:',
    '    - id: t',
    '      shell: bash',
    '      env:',
    '        T: ${{ github.event.pull_request.title }}',
    '      run: echo "title=$T" >> "$GITHUB_OUTPUT"',
    '    - shell: bash',
    '      run: echo ${{ steps.t.outputs.title }}',
    '',
  ].join('\n');

  const first = byRule(await scanTree(t, { 'action.yml': action }), RULE);
  const second = byRule(await scanTree(t, { 'action.yml': action }), RULE);
  assert.equal(first.length, 1);
  assert.equal(first[0].line, 11);
  assert.deepEqual(first, second);
});

test('actions/expression-dataflow preserves taint on += appends and inside compound blocks', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          X="$B"',
    '          X+="safe"',
    '          echo "app=$X" >> "$GITHUB_OUTPUT"',
    '          echo "kept=$B" >> "$GITHUB_OUTPUT"',
    '          if false; then',
    '            echo "kept=safe" > "$GITHUB_OUTPUT"',
    '          fi',
    '      - run: |',
    '          echo ${{ steps.t.outputs.app }}',
    '          echo ${{ steps.t.outputs.kept }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(byRule(result, RULE).length, 2);
});

test('actions/expression-dataflow does not double-report combined expressions owned by script-injection', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '      - run: echo "${{ steps.t.outputs.body || github.event.comment.body }}"',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(byRule(result, 'actions/script-injection').length, 1);
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/expression-dataflow masks heredoc bodies and distinguishes stdout from stderr redirections', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: doc',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    "          cat <<'EOF' > example.sh",
    '          echo "body=$B" >> "$GITHUB_OUTPUT"',
    '          EOF',
    '          echo "real=$B" >> "$GITHUB_OUTPUT"',
    "          cat <<'EOF' > other.sh",
    '          echo "real=safe" > "$GITHUB_OUTPUT"',
    '          EOF',
    '          echo "err=$B" 2>> "$GITHUB_OUTPUT"',
    '          echo "out=$B" 1>> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          echo ${{ steps.doc.outputs.body }}',
    '          echo ${{ steps.doc.outputs.err }}',
    '          echo ${{ steps.doc.outputs.real }}',
    '          echo ${{ steps.doc.outputs.out }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 2);
  assert.match(findings[0].message, /steps\.doc\.outputs\.real/);
  assert.match(findings[1].message, /steps\.doc\.outputs\.out/);
});

test('actions/expression-dataflow handles printf width/precision, format reuse and multiline keys', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          printf \'prec=%.*s\\n\' 100 "$B" >> "$GITHUB_OUTPUT"',
    '          printf \'%s\\n\' "safe=1" "reused=$B" >> "$GITHUB_OUTPUT"',
    '          printf \'first=1\\nsecond=%s\\n\' "$B" >> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          echo ${{ steps.t.outputs.safe }}',
    '          echo ${{ steps.t.outputs.first }}',
    '          echo ${{ steps.t.outputs.prec }}',
    '          echo ${{ steps.t.outputs.reused }}',
    '          echo ${{ steps.t.outputs.second }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 3);
  assert.match(findings[0].message, /steps\.t\.outputs\.prec/);
  assert.match(findings[1].message, /steps\.t\.outputs\.reused/);
  assert.match(findings[2].message, /steps\.t\.outputs\.second/);
});

test('actions/expression-dataflow terminates on deeply nested and wide expressions', async (t) => {
  const deep = `${'f('.repeat(40)}steps.t.outputs.body${')'.repeat(40)}`;
  const wide3200 = `format(${Array.from({ length: 3200 }, () => "'x'").join(', ')})`;
  const wide800 = `format(${Array.from({ length: 800 }, () => "'x'").join(', ')})`;
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    `      - run: echo \${{ ${deep} }}`,
    `      - run: echo \${{ ${wide3200} }}`,
    `      - run: echo \${{ ${wide3200} }}`,
    `      - run: echo \${{ ${wide3200} }}`,
    `      - run: echo \${{ ${wide3200} }}`,
    `      - run: echo \${{ ${wide3200} }}`,
    `      - run: echo \${{ ${wide800} }}`,
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/expression-dataflow propagates across an 8-job chain with large scripts without hitting work limits', async (t) => {
  const lines = ['on: pull_request', 'permissions: {}', 'jobs:'];
  const filler = Array.from({ length: 80 }, (_, index) => `          echo "ok-${index}"`);
  for (let jobIndex = 0; jobIndex < 8; jobIndex += 1) {
    lines.push(`  j${jobIndex}:`);
    if (jobIndex > 0) lines.push(`    needs: j${jobIndex - 1}`);
    lines.push('    runs-on: ubuntu-latest');
    if (jobIndex < 7) {
      lines.push('    outputs:');
      lines.push('      body: ${{ steps.s.outputs.body }}');
    }
    lines.push('    steps:');
    lines.push('      - id: s');
    lines.push('        env:');
    lines.push(
      jobIndex === 0
        ? '          B: ${{ github.event.pull_request.title }}'
        : `          B: \${{ needs.j${jobIndex - 1}.outputs.body }}`,
    );
    if (jobIndex < 7) {
      lines.push('        run: |');
      lines.push(...filler);
      lines.push('          echo "body=$B" >> "$GITHUB_OUTPUT"');
    } else {
      lines.push('        run: echo $B');
    }
  }
  lines.push('');

  const result = await scanTree(t, { [WORKFLOW]: lines.join('\n') });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(result.diagnostics.filter((entry) => entry.code === 'workflow-output-work-limit').length, 0);
  assert.equal(result.diagnostics.filter((entry) => entry.code === 'shell-parser-work-limit').length, 0);
});

test('actions/expression-dataflow enforces MAX_TAINTED_OUTPUTS limit cleanly', async (t) => {
  const writes = Array.from({ length: 520 }, (_, index) => `          echo "k${index}=$B" >> "$GITHUB_OUTPUT"`);
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    ...writes,
    '      - run: echo ${{ steps.t.outputs.k0 }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.ok(result.diagnostics.some((entry) => entry.code === 'workflow-output-work-limit'));
});

test('actions/expression-dataflow handles arithmetic bitshifts, ANSI-C quoting and nested compound branches', async (t) => {
  const arithYaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          n=$((1 << 2))',
    '          (( m = 1 << 3 ))',
    '          if (( 1 << 2 )); then',
    '            echo ok',
    '          fi',
    '          while (( 0 << 1 )); do',
    '            echo never',
    '          done',
    "          msg=$'it\\'s'",
    "          cat <<EOF > doc.txt",
    '          echo "fake=$B" >> "$GITHUB_OUTPUT"',
    '          EOF',
    '          echo "real=$B" >> "$GITHUB_OUTPUT"',
    '          if false; then if true; then',
    '            echo ok',
    '          fi',
    '            echo "real=safe" > "$GITHUB_OUTPUT"',
    '          fi',
    '          echo "kept2=$B" >> "$GITHUB_OUTPUT"',
    '          if true; then',
    '            echo ok',
    '          else if true; then',
    '            echo inner',
    '          fi',
    '            echo "kept2=safe" > "$GITHUB_OUTPUT"',
    '          fi',
    '      - run: |',
    '          echo ${{ steps.t.outputs.fake }}',
    '          echo ${{ steps.t.outputs.real }}',
    '          echo ${{ steps.t.outputs.kept2 }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: arithYaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 2);
  assert.match(findings[0].message, /steps\.t\.outputs\.real/);
  assert.match(findings[1].message, /steps\.t\.outputs\.kept2/);
});

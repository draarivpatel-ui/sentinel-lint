import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const RULE = 'k8s/privileged-container';

function pod(containerLines) {
  return [
    'apiVersion: v1',
    'kind: Pod',
    'spec:',
    '  containers:',
    '    - name: app',
    ...containerLines,
    '',
  ].join('\n');
}

async function positions(t, text, file = 'k8s/pod.yaml') {
  const result = await scanTree(t, { [file]: text });
  return byRule(result, RULE).map((finding) => [finding.line, finding.column]);
}

test('k8s/privileged-container flags a privileged security context', async (t) => {
  const text = pod([
    '      securityContext:',
    '        # needed for the device plugin',
    '        capabilities:',
    '          drop: [ALL]',
    '',
    '        privileged: true # temporary',
  ]);
  const result = await scanTree(t, { 'k8s/pod.yaml': text });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'critical');
  assert.equal(findings[0].cwe, 'CWE-250');
  assert.equal(findings[0].line, 11);
  assert.equal(findings[0].column, 9);
  assert.match(findings[0].message, /privileged: true/);
});

test('k8s/privileged-container flags a flow mapping and a list item key', async (t) => {
  const flow = '      securityContext: { runAsUser: 0, privileged: true }';
  assert.deepEqual(await positions(t, pod([flow])), [[6, flow.indexOf('privileged') + 1]]);
  assert.deepEqual(
    await positions(t, 'containers:\n- securityContext:\n    privileged: true\n  name: app\n'),
    [[3, 5]],
  );
});

test('k8s/privileged-container flags --privileged in command and args', async (t) => {
  assert.deepEqual(await positions(t, pod(['      args: ["--debug", "--privileged"]'])), [[6, 26]]);
  assert.deepEqual(
    await positions(t, pod(['      command:', '      - dockerd', '      - --privileged=true', '      image: app:1.0.0'])),
    [[8, 9]],
  );
  assert.deepEqual(
    await positions(t, pod(['      args:', '        - |', '          docker run --privileged app'])),
    [[8, 22]],
  );
});

test('k8s/privileged-container covers every manifest directory and only those', async (t) => {
  const text = pod(['      securityContext:', '        privileged: true']);
  for (const file of ['k8s/a.yml', 'ops/manifests/a.yaml', 'deploy/prod/a.yaml', 'charts/app/templates/a.yaml']) {
    assert.equal((await positions(t, text, file)).length, 1, file);
  }
  assert.equal((await positions(t, text, 'config/a.yaml')).length, 0);
});

test('k8s/privileged-container reads through Helm control lines', async (t) => {
  const text = pod([
    '      securityContext:',
    '{{- if .Values.debug }}',
    '        privileged: true',
    '{{- end }}',
  ]);
  assert.deepEqual(await positions(t, text, 'charts/app/templates/pod.yaml'), [[8, 9]]);
});

test('k8s/privileged-container accepts a hardened security context', async (t) => {
  const text = pod([
    '      securityContext:',
    '        privileged: false',
    '        allowPrivilegeEscalation: false',
    '        # privileged: true',
    '      args: ["--privileged=false", "--privileged-ports", "--no-privileged"]',
  ]);
  assert.deepEqual(await positions(t, text), []);
});

test('k8s/privileged-container ignores the same words outside a container spec', async (t) => {
  const text = [
    'kind: ConfigMap',
    'metadata:',
    '  annotations:',
    '    note: never pass --privileged',
    'securityContext:',
    '  runAsNonRoot: true',
    'settings:',
    '  privileged: true',
    'data:',
    '  pod.yaml: |',
    '    securityContext:',
    '      privileged: true',
    '',
  ].join('\n');
  assert.deepEqual(await positions(t, text), []);
});

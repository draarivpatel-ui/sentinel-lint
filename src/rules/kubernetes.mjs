/**
 * Adapter: Kubernetes manifests and Helm charts.
 *
 * Manifests are read line by line with indentation, like the Actions adapter,
 * so Helm templates that are not valid YAML can still be scanned.
 */

import { defineRule } from '../rule-api.mjs';
import { findYamlScalarBlockEnd, scanYamlNodeLine, stripYamlComment, workflowLines } from './workflow-steps.mjs';

const DOCS = 'docs/rules.md#';
const KUBERNETES_GLOBS = ['k8s', 'manifests', 'deploy', 'charts'].flatMap((directory) => [
  `**/${directory}/**/*.yaml`,
  `**/${directory}/**/*.yml`,
]);
const MAX_FINDINGS_PER_FILE = 100;

const FLOW_PRIVILEGED_RE = /[{,][ \t]*(["']?)privileged\1[ \t]*:[ \t]*true[ \t]*[,}]/i;
const PRIVILEGED_FLAG_RE = /(?:^|[\s"',[])(--privileged)(?:=true)?(?=$|[\s"',\]])/;

export const privilegedContainerRule = defineRule({
  id: 'k8s/privileged-container',
  title: 'Kubernetes container runs in privileged mode',
  category: 'k8s',
  severity: 'critical',
  cwe: 'CWE-250',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: `${DOCS}k8sprivileged-container`,
  rationale:
    'A privileged container has nearly all capabilities of the node, including access to its devices. A compromised workload can leave the container and take over the node and the other pods on it.',
  fix: 'Remove privileged: true or the --privileged flag. Set allowPrivilegeEscalation: false, drop all capabilities and add back only the ones the workload needs.',
  appliesTo: KUBERNETES_GLOBS,
  check(ctx) {
    const findings = [];
    const lines = workflowLines(ctx.text);
    // The securityContext, command or args mapping that is currently open.
    let block = null;

    for (let index = 0; index < lines.length; index += 1) {
      if (findings.length >= MAX_FINDINGS_PER_FILE) break;
      const line = stripYamlComment(lines[index]);
      // Helm control lines may sit at any indentation without ending a block.
      if (line.trim() === '' || /^\s*\{\{/.test(line)) continue;

      const indent = line.length - line.trimStart().length;
      if (block !== null) {
        const listItem = block.kind === 'command' && indent === block.indent && /^\s*-\s/.test(line);
        if (indent <= block.indent && !listItem) block = null;
      }

      if (block === null || block.kind === 'securityContext') {
        const node = scanYamlNodeLine(line);
        if (node === null) continue;
        if (/^[|>][-+0-9]*$/.test(node.value.trim())) {
          // Text such as a script or an embedded file is not part of the spec.
          index = findYamlScalarBlockEnd(lines, index, node.scalarBaseIndent);
          continue;
        }
        if (block !== null) {
          if (node.key === 'privileged' && /^true$/i.test(node.value.trim())) {
            findings.push({
              line: index + 1,
              column: node.keyIndent + 1,
              message: 'This securityContext sets privileged: true. Remove it and grant only the capabilities the workload needs.',
            });
          }
          continue;
        }
        if (node.key === 'securityContext') {
          block = { kind: 'securityContext', indent: node.keyIndent };
          const flow = FLOW_PRIVILEGED_RE.exec(node.value);
          if (flow !== null) {
            findings.push({
              line: index + 1,
              column: node.valueStart + flow.index + flow[0].indexOf('privileged') + 1,
              message: 'This securityContext sets privileged: true. Remove it and grant only the capabilities the workload needs.',
            });
          }
          continue;
        }
        if (node.key !== 'command' && node.key !== 'args') continue;
        block = { kind: 'command', indent: node.keyIndent };
      }

      const flag = PRIVILEGED_FLAG_RE.exec(line);
      if (flag !== null) {
        findings.push({
          line: index + 1,
          column: flag.index + flag[0].indexOf('--privileged') + 1,
          message: 'This container command passes --privileged. Remove the flag and grant only the capabilities the workload needs.',
        });
      }
    }
    return findings;
  },
});

export const kubernetesRules = Object.freeze([privilegedContainerRule]);

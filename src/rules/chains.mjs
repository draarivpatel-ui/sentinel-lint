/** Repository-scope cross-surface chain rule adapter. */

import { defineRule } from '../rule-api.mjs';
import { collectWorkflowRiskEvidence } from './action-evidence.mjs';
import { collectAgentRiskEvidence } from './agent-evidence.mjs';
import { isAgentInstructionFile } from './agent.mjs';
import { correlateChainEvidence } from './correlation.mjs';
import { collectMcpRiskEvidence } from './mcp-evidence.mjs';
import { isMcpConfigFile } from './helpers.mjs';

const DOCS = 'docs/rules.md#';

function isRepositoryWorkflow(file) {
  return /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(file.path);
}

export const ciToAgentEscalation = defineRule({
  id: 'chain/ci-to-agent-escalation',
  title: 'CI privilege evidence combines with agent or MCP control evidence',
  category: 'chain',
  severity: 'critical',
  cwe: 'CWE-829',
  owasp: ['LLM01:2023 Prompt Injection', 'A05:2021-Security Misconfiguration'],
  docsUrl: DOCS + 'chainci-to-agent-escalation',
  rationale:
    'A write-capable or supply-chain exposed workflow and a risky agent instruction or MCP configuration are separate surfaces of one automation trust boundary. Correlating high-confidence evidence helps reviewers investigate the combined escalation path without claiming proof of exploitation.',
  fix: 'Reduce workflow token and trigger privilege, pin actions, remove hostile or overbroad agent instructions, and isolate or restrict risky MCP servers before using the surfaces together.',
  scope: 'repo',
  check(ctx) {
    const workflows = [];
    const surfaces = [];
    for (const file of ctx.files) {
      if (isRepositoryWorkflow(file)) {
        const evidence = collectWorkflowRiskEvidence(file, ctx);
        if (evidence.length > 0) workflows.push({ file, evidence });
        continue;
      }
      if (isAgentInstructionFile(file)) {
        const evidence = collectAgentRiskEvidence(file);
        if (evidence.length > 0) surfaces.push({ file, evidence, surfaceType: 'agent' });
        continue;
      }
      if (isMcpConfigFile(file)) {
        const evidence = collectMcpRiskEvidence(file);
        if (evidence.length > 0) surfaces.push({ file, evidence, surfaceType: 'mcp' });
      }
    }
    return correlateChainEvidence(workflows, surfaces).map((finding) => ({
      file: finding.workflowPath,
      line: finding.line,
      column: finding.column,
      message: finding.message,
      related: finding.related,
    }));
  },
});

export const chainRules = Object.freeze([ciToAgentEscalation]);

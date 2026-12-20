/**
 * Adapter: package supply-chain configuration.
 *
 * Parses JSON manifests with the position-preserving reader so findings point
 * directly at the offending value.
 */

import { defineRule } from '../rule-api.mjs';
import {
  JsonDocumentError,
  getEntries,
  getMember,
  parseJsonDocument,
  stringValue,
} from '../json-pos.mjs';

const DOCS = 'docs/rules.md#';
const LIFECYCLE_SCRIPTS = new Set(['preinstall', 'install', 'postinstall']);
const OWASP_INTEGRITY = 'A08:2021-Software and Data Integrity Failures';

const SHELL_PIPE_PATTERN = /(?<!\|)\|(?!\|)/;
const FETCH_TOOL_PATTERN = /\b(?:curl|wget)\b/i;
const NODE_EVAL_PATTERN = /\bnode\s+(?:-[A-Za-z0-9-]+\s+)*(?:-e|--eval)\b/i;
const EXTERNAL_SCRIPT_PATTERN = /(?:^|[\s;&"'`])(?:\.\.\/|\/(?:tmp|var|opt|etc|usr|home|root)\/|~\/|https?:\/\/)/i;

function classifyLifecycleRisk(command) {
  if (FETCH_TOOL_PATTERN.test(command) && SHELL_PIPE_PATTERN.test(command)) {
    return 'fetches remote content and pipes it to another command';
  }
  if (FETCH_TOOL_PATTERN.test(command)) {
    return 'invokes curl or wget during package installation';
  }
  if (NODE_EVAL_PATTERN.test(command)) {
    return 'runs inline JavaScript via node -e or node --eval';
  }
  if (SHELL_PIPE_PATTERN.test(command)) {
    return 'uses a shell pipeline during package installation';
  }
  if (EXTERNAL_SCRIPT_PATTERN.test(command)) {
    return 'invokes a script or URL outside the repository';
  }
  return null;
}

export const lifecycleScriptRule = defineRule({
  id: 'supply-chain/lifecycle-script',
  title: 'Package install lifecycle script runs a risky command',
  category: 'supply-chain',
  severity: 'error',
  cwe: 'CWE-829',
  owasp: [OWASP_INTEGRITY],
  precision: 'high',
  securitySeverity: '8.0',
  docsUrl: `${DOCS}supply-chainlifecycle-script`,
  rationale:
    'Install lifecycle scripts (preinstall, install and postinstall) execute automatically during dependency installation. Commands that fetch remote content, pipe into a shell, evaluate inline code with node -e or invoke scripts outside the repository are a common supply-chain execution vector.',
  fix:
    'Remove unnecessary install scripts, replace remote fetches or inline eval with a checked-in script under the repository, and review lifecycle hooks before installing with --ignore-scripts when possible.',
  appliesTo: ['**/package.json'],
  check(ctx) {
    let root;
    try {
      root = parseJsonDocument(ctx.text);
    } catch (error) {
      if (error instanceof JsonDocumentError) return [];
      throw error;
    }

    const scripts = getMember(root, 'scripts');
    if (scripts === null || scripts.value.type !== 'object') return [];

    const findings = [];
    for (const entry of getEntries(scripts.value)) {
      if (!LIFECYCLE_SCRIPTS.has(entry.key)) continue;
      const command = stringValue(entry.value);
      if (command === null) continue;
      const reason = classifyLifecycleRisk(command);
      if (reason === null) continue;
      findings.push({
        line: entry.value.line,
        column: entry.value.column,
        message: `Lifecycle script "${entry.key}" ${reason}.`,
      });
    }
    return findings;
  },
});

export const supplyChainRules = Object.freeze([lifecycleScriptRule]);

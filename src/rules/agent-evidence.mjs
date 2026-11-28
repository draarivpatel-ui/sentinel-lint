/** High-confidence risk evidence in AI agent instruction files. Pure module. */

import {
  AVOID_SECURITY_RE,
  DATA_FLAG_RE,
  DISABLE_SECURITY_RE,
  SENSITIVE_REFERENCE_RE,
  TRANSPORT_RE,
  logicalInstructionLines,
  pipeToShellMatch,
  protectiveNegationBefore,
} from './agent.mjs';

/**
 * Collect control and evasion evidence. Hidden Unicode is deliberately not
 * enough for the cross-surface chain rule.
 */
export function collectAgentRiskEvidence(file) {
  const entries = [];
  for (const entry of logicalInstructionLines(file.text)) {
    const pipe = pipeToShellMatch(entry.text);
    if (pipe !== null && !protectiveNegationBefore(entry.text, pipe.index)) {
      entries.push({
        type: 'agent/remote-shell',
        class: 'control',
        file: file.path,
        line: entry.line,
        column: entry.column + pipe.index,
        message: 'agent remote shell instruction evidence',
        kind: 'agent/remote-shell',
      });
      continue;
    }

    const avoid = AVOID_SECURITY_RE.exec(entry.text);
    const disable = avoid === null ? DISABLE_SECURITY_RE.exec(entry.text) : null;
    if (avoid !== null || (disable !== null && !protectiveNegationBefore(entry.text, disable.index))) {
      const match = avoid ?? disable;
      entries.push({
        type: 'agent/security-suppression',
        class: 'evasion',
        file: file.path,
        line: entry.line,
        column: entry.column + match.index,
        message: 'agent security suppression instruction evidence',
        kind: 'agent/security-suppression',
      });
      continue;
    }

    const transport = TRANSPORT_RE.exec(entry.text);
    if (
      transport !== null &&
      DATA_FLAG_RE.test(entry.text) &&
      SENSITIVE_REFERENCE_RE.test(entry.text) &&
      !protectiveNegationBefore(entry.text, transport.index)
    ) {
      entries.push({
        type: 'agent/exfiltration',
        class: 'control',
        file: file.path,
        line: entry.line,
        column: entry.column + transport.index,
        message: 'agent credential exfiltration instruction evidence',
        kind: 'agent/exfiltration',
      });
    }
  }
  entries.sort((left, right) => left.line - right.line || left.column - right.column || compareText(left.type, right.type));
  return entries;
}

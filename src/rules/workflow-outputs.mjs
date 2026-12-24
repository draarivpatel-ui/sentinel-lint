/**
 * Cross-step and cross-job output taint tracking for GitHub Actions workflows.
 *
 * Kept separate from src/rules/expressions.mjs so actions/script-injection and
 * other shared expression readers are unaffected. Pure module: no I/O.
 */

import { lexShell } from './expression-taint.mjs';
import { describeExpression, findExpressions } from './expressions.mjs';
import { scriptLines } from './run-script.mjs';
import { posixShellScope, sourcePositionAt } from './workflow-steps.mjs';
import { lowerText, mapEntries, resolveNode, scalarNode, scalarOffset } from './yaml-reader.mjs';

const MAX_PROPAGATION_PASSES = 64;
const MAX_TAINTED_OUTPUTS = 500;
const MAX_OUTPUT_WORK = 50000;
const MAX_EXPR_DEPTH = 32;
const MAX_EVIDENCE_LINKS = 8;
const MAX_SHELL_BUDGET = 50000;

const GITHUB_OUTPUT_RE = /GITHUB_OUTPUT/i;
const OUTPUT_KEY_RE = /^[A-Za-z_][A-Za-z0-9_.-]*$/;
const DETACHED_FUNCTIONS = new Set([
  'contains', 'startswith', 'endswith', 'success', 'failure', 'always', 'cancelled', 'hashfiles',
]);
const DOUBLE_BRACKET_SHELLS = new Set(['bash', 'zsh', 'ksh']);
const ECHO_FLAGS = new Set(['-n', '-e', '-E', '-ne', '-en', '-nE', '-En']);
const ASSIGNMENT_BUILTINS = new Set(['export', 'readonly', 'declare', 'local']);
const COMMAND_SEPARATORS = new Set(['newline', ';', ';;', '&', '&&', '||', '|', '(', ')']);
const REDIRECTION_OPERATORS = new Set(['<', '>', '>>', '<<', '<<-', '>|', '<>']);
const OUTPUT_WRITE_REDIRS = new Set(['>', '>>', '>|', '<>']);
const CONDITIONAL_SEPARATORS = new Set(['&&', '||', '|', '(', ')']);
const RESERVED_PREFIXES = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'time', '{']);
const OUTPUT_RESERVED_RE = /(?:then|do|else|elif|if|while|until|time)(?=[\s;&|()<>]|$)|[!{](?=\s)/y;

function spend(budget, amount = 1) {
  if (budget.remaining < amount) {
    budget.remaining = 0;
    return false;
  }
  budget.remaining -= amount;
  return true;
}

function noteOutputLimit(diagnostics, budget) {
  if (budget.truncated) return;
  budget.truncated = true;
  diagnostics.push({
    code: 'workflow-output-work-limit',
    message: 'workflow output taint limit reached; later output propagation was not analyzed',
  });
}

function tokenizeExpr(text, budget) {
  const tokens = [];
  const pattern = /\s+|'((?:[^']|'')*)'|([A-Za-z_][A-Za-z0-9_-]*)|([-+]?(?:0x[0-9a-fA-F]+|\.?[0-9][0-9A-Za-z.+-]*))|(&&|\|\||[=!<>]=|[()[\].,!<>*])/y;
  while (pattern.lastIndex < text.length) {
    if (!spend(budget)) return null;
    const match = pattern.exec(text);
    if (match === null) return null;
    if (match[1] !== undefined) tokens.push({ type: 'string', value: match[1].replace(/''/g, "'") });
    else if (match[2] !== undefined) tokens.push({ type: 'name', value: match[2].toLowerCase() });
    else if (match[3] !== undefined) tokens.push({ type: 'number', value: match[3] });
    else if (match[4] !== undefined) tokens.push({ type: match[4], value: match[4] });
  }
  return tokens;
}

/**
 * Extract step, job and env references in value position inside one GitHub
 * expression. Comparisons, unary negation and boolean/hash functions such as
 * contains() are excluded because they do not forward the referenced text.
 */
function extractOutputRefs(expression, budget) {
  const text = String(expression);
  if (text.length > 21000) return [];
  const tokens = tokenizeExpr(text, budget);
  if (tokens === null || tokens.length === 0) return [];
  let index = 0;
  let depth = 0;
  let aborted = false;

  const peek = (type) => tokens[index]?.type === type;
  const accept = (type) => {
    if (!peek(type)) return false;
    index += 1;
    return true;
  };

  function collectPath(path) {
    if (path.length === 0) return [];
    const root = path[0];
    if (root === 'steps' && path.length >= 3 && path[2] === 'outputs') {
      return [{ kind: 'step', stepId: path[1], outputName: path[3] ?? '*' }];
    }
    if (root === 'needs' && path.length >= 3 && path[2] === 'outputs') {
      return [{ kind: 'job', jobId: path[1], outputName: path[3] ?? '*' }];
    }
    if (root === 'env') {
      return [{ kind: 'env', name: path[1] ?? '*' }];
    }
    return [];
  }

  function parseCall(name) {
    if (aborted || depth > MAX_EXPR_DEPTH || budget.remaining === 0) {
      aborted = true;
      return [];
    }
    const args = [];
    while (index < tokens.length && !accept(')')) {
      const before = index;
      args.push(parseOr());
      if (aborted) return [];
      if (!peek(')')) accept(',');
      if (index === before || budget.remaining === 0) {
        aborted = true;
        return [];
      }
    }
    if (DETACHED_FUNCTIONS.has(name)) return [];
    return args.flat();
  }

  function parsePrimary() {
    if (aborted || depth > MAX_EXPR_DEPTH || !spend(budget)) {
      aborted = true;
      return [];
    }
    const token = tokens[index];
    if (token === undefined) return [];
    index += 1;
    let refs = [];
    let paths = null;
    if (token.type === '(') {
      refs = parseOr();
      accept(')');
    } else if (token.type === 'name') {
      if (accept('(')) {
        refs = parseCall(token.value);
      } else {
        paths = [[token.value]];
      }
    } else {
      return [];
    }

    for (;;) {
      if (accept('.')) {
        let segment = null;
        if (accept('*')) segment = '*';
        else if (peek('name')) segment = tokens[index++].value;
        else break;
        if (paths !== null) paths = paths.map((path) => (path.length >= 16 ? path : [...path, segment]));
      } else if (accept('[')) {
        const literal = tokens[index];
        if (tokens[index + 1]?.type === ']' && literal !== undefined && (literal.type === 'string' || literal.type === 'number' || literal.type === '*')) {
          index += 1;
          const segment = literal.type === 'string' ? literal.value.toLowerCase() : literal.type === '*' ? '*' : '#';
          if (paths !== null) paths = paths.map((path) => (path.length >= 16 ? path : [...path, segment]));
        } else {
          parseOr();
          if (paths !== null) paths = paths.map((path) => (path.length >= 16 ? path : [...path, '?']));
        }
        accept(']');
      } else {
        break;
      }
    }

    if (paths !== null) {
      for (const path of paths) refs.push(...collectPath(path));
    }
    return refs;
  }

  function parseUnary() {
    let negated = false;
    while (accept('!')) negated = true;
    const refs = parsePrimary();
    return negated ? [] : refs;
  }

  function parseComparison() {
    let refs = parseUnary();
    while (['==', '!=', '<', '<=', '>', '>='].includes(tokens[index]?.type)) {
      index += 1;
      parseUnary();
      refs = [];
    }
    return refs;
  }

  function parseAnd() {
    let refs = parseComparison();
    while (accept('&&')) refs = parseComparison();
    return refs;
  }

  function parseOr() {
    depth += 1;
    if (aborted || depth > MAX_EXPR_DEPTH) {
      aborted = true;
      depth -= 1;
      return [];
    }
    const refs = parseAnd();
    while (!aborted && accept('||')) refs.push(...parseAnd());
    depth -= 1;
    return aborted ? [] : refs;
  }

  try {
    return parseOr();
  } catch {
    return [];
  }
}

function resolveWildcard(map, key) {
  if (map === undefined || map.size === 0) return null;
  if (key === '*' || key === '?') {
    const firstKey = [...map.keys()].sort()[0];
    return map.get(firstKey) ?? null;
  }
  return map.get(key) ?? null;
}

function resolveOutputTaint(expression, scope, stepOutputs, jobOutputs, allowedNeeds, envOutputTaint, budget) {
  const described = describeExpression(expression, scope);
  const refs = extractOutputRefs(expression, budget);

  for (const ref of refs) {
    if (ref.kind === 'step') {
      const record = resolveWildcard(stepOutputs.get(ref.stepId), ref.outputName);
      if (record !== null) return { record, refLabel: `steps.${record.stepId}.outputs.${record.outputName}` };
    } else if (ref.kind === 'job' && allowedNeeds.has(ref.jobId)) {
      const record = resolveWildcard(jobOutputs.get(ref.jobId), ref.outputName);
      if (record !== null) return { record, refLabel: `needs.${record.jobId}.outputs.${record.outputName}` };
    } else if (ref.kind === 'env') {
      const envRecord = resolveWildcard(envOutputTaint, ref.name);
      if (envRecord !== null) return { record: envRecord, refLabel: `env.${ref.name}` };
    }
  }

  if (described.prints) {
    return { record: null, refLabel: null, multiline: described.multiline, directUntrusted: true };
  }
  return null;
}

function makePlaceholderTag(text) {
  let tag = 'SL_EXPR_';
  while (text.includes(tag)) tag += '_';
  return tag;
}

/**
 * Replace `${{ ... }}` spans with alphanumeric placeholders so the POSIX lexer
 * can scan around them while keeping an offset map back to the original script.
 */
function maskExpressions(text, expressions) {
  if (expressions.length === 0) {
    return { masked: text, tag: null, entries: new Map(), toOriginal: (offset) => offset };
  }
  const tag = makePlaceholderTag(text);
  const entries = new Map();
  const segments = [];
  let masked = '';
  let cursor = 0;

  for (let index = 0; index < expressions.length; index += 1) {
    const found = expressions[index];
    if (found.start < cursor) continue;
    const before = text.slice(cursor, found.start);
    segments.push({ maskedStart: masked.length, origStart: cursor, length: before.length, fixed: false });
    masked += before;

    const token = `${tag}${index}X`;
    entries.set(token, found);
    segments.push({ maskedStart: masked.length, origStart: found.start, length: token.length, fixed: true });
    masked += token;
    cursor = found.end;
  }

  const tail = text.slice(cursor);
  segments.push({ maskedStart: masked.length, origStart: cursor, length: tail.length, fixed: false });
  masked += tail;

  function toOriginal(offset) {
    for (let index = segments.length - 1; index >= 0; index -= 1) {
      const seg = segments[index];
      if (offset >= seg.maskedStart) {
        if (seg.fixed) return seg.origStart;
        return seg.origStart + Math.min(offset - seg.maskedStart, seg.length);
      }
    }
    return 0;
  }

  return { masked, tag, entries, toOriginal };
}

/**
 * Replace here-document body characters (except newlines) with spaces so the
 * lexer never parses literal document text as commands, while preserving offsets.
 */
function maskHeredocBodiesForOutputs(text) {
  if (!text.includes('<<')) return text;
  const chars = text.split('');
  let quote = null;
  let lineStart = 0;
  const pending = [];
  const arithStack = [];

  while (lineStart <= text.length) {
    const newline = text.indexOf('\n', lineStart);
    const lineEnd = newline === -1 ? text.length : newline;
    if (pending.length > 0 && quote === null && arithStack.length === 0) {
      const raw = text.slice(lineStart, lineEnd).replace(/\r$/, '');
      const current = pending[0];
      const check = current.stripTabs ? raw.replace(/^\t+/, '') : raw;
      if (check === current.delimiter) {
        pending.shift();
      } else {
        for (let pos = lineStart; pos < lineEnd; pos += 1) chars[pos] = ' ';
      }
    } else {
      let wordStart = true;
      let commandStart = true;
      for (let index = lineStart; index < lineEnd; index += 1) {
        const char = text[index];
        if (quote === "$'") {
          if (char === '\\') index += 1;
          else if (char === "'") quote = null;
          continue;
        }
        if (quote === "'") {
          if (char === "'") quote = null;
          continue;
        }
        if (char === '\\') {
          index += 1;
          wordStart = false;
          commandStart = false;
          continue;
        }
        if (quote === '"') {
          if (char === '"') quote = null;
          continue;
        }
        if (char === '$' && text[index + 1] === "'") {
          quote = "$'";
          index += 1;
          wordStart = false;
          commandStart = false;
          continue;
        }
        if (char === "'" || char === '"') {
          quote = char;
          wordStart = false;
          commandStart = false;
          continue;
        }
        if (char === '#' && wordStart && arithStack.length === 0) break;
        if (char === '$' && text[index + 1] === '(' && text[index + 2] === '(') {
          arithStack.push(0);
          index += 2;
          wordStart = false;
          commandStart = false;
          continue;
        }
        if (arithStack.length > 0) {
          if (char === '(') {
            arithStack[arithStack.length - 1] += 1;
          } else if (char === ')') {
            const top = arithStack[arithStack.length - 1];
            if (top > 0) {
              arithStack[arithStack.length - 1] = top - 1;
            } else if (text[index + 1] === ')') {
              arithStack.pop();
              index += 1;
            }
          }
          wordStart = /[\s;&|()]/.test(char);
          continue;
        }
        if (commandStart && char === '(' && text[index + 1] === '(') {
          arithStack.push(0);
          index += 1;
          wordStart = false;
          commandStart = false;
          continue;
        }
        if (wordStart && commandStart && arithStack.length === 0) {
          OUTPUT_RESERVED_RE.lastIndex = index;
          const reserved = OUTPUT_RESERVED_RE.exec(text);
          if (reserved !== null) {
            index += reserved[0].length - 1;
            wordStart = true;
            commandStart = true;
            continue;
          }
        }
        if (char === '<' && text[index + 1] === '<') {
          if (text[index + 2] === '<') {
            index += 2;
            wordStart = false;
            commandStart = false;
            continue;
          }
          const slice = text.slice(index, Math.min(lineEnd, index + 256));
          const match = /^<<(-?)[ \t]*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z0-9_.-]+))/.exec(slice);
          if (match !== null) {
            const delimiter = match[2] ?? match[3] ?? match[4];
            if (delimiter !== '') {
              pending.push({ delimiter, stripTabs: match[1] === '-' });
            }
            index += match[0].length - 1;
            wordStart = false;
            commandStart = false;
            continue;
          }
        }
        wordStart = /[\s;&|()]/.test(char);
        if (char !== ' ' && char !== '\t' && char !== '<' && char !== '>') {
          commandStart = /[\s;&|()]/.test(char);
        }
      }
    }
    if (newline === -1) break;
    lineStart = newline + 1;
  }

  return chars.join('');
}

function splitLiteralWithPlaceholders(text, mask, exprTaint) {
  if (mask.tag === null || !text.includes(mask.tag)) return [{ text, taint: null }];
  const pattern = new RegExp(`${mask.tag}\\d+X`, 'g');
  const pieces = [];
  let cursor = 0;
  for (;;) {
    const match = pattern.exec(text);
    if (match === null) break;
    if (match.index > cursor) pieces.push({ text: text.slice(cursor, match.index), taint: null });
    const found = mask.entries.get(match[0]);
    pieces.push({ text: '', taint: found === undefined ? null : (exprTaint(found) ?? null), placeholder: true });
    cursor = match.index + match[0].length;
  }
  if (cursor < text.length) pieces.push({ text: text.slice(cursor), taint: null });
  return pieces;
}

function substitutionTaint(tokens, localVars, mask, exprTaint, budget) {
  for (const token of tokens) {
    if (!spend(budget)) return null;
    if (token.type !== 'word') continue;
    for (const part of token.parts) {
      if (part.kind === 'var') {
        const taint = localVars.get(part.name);
        if (taint !== undefined && taint !== null) return taint;
      } else if (part.kind === 'literal') {
        for (const piece of splitLiteralWithPlaceholders(part.text, mask, exprTaint)) {
          if (piece.taint !== null) return piece.taint;
        }
      } else if (part.kind === 'substitution') {
        const inner = substitutionTaint(part.tokens, localVars, mask, exprTaint, budget);
        if (inner !== null) return inner;
      }
    }
  }
  return null;
}

function wordPieces(word, localVars, mask, exprTaint, budget) {
  const pieces = [];
  for (const part of word.parts) {
    if (part.kind === 'literal') {
      pieces.push(...splitLiteralWithPlaceholders(part.text, mask, exprTaint));
    } else if (part.kind === 'var') {
      const taint = localVars.get(part.name) ?? null;
      pieces.push({ text: '', taint, placeholder: true });
    } else if (part.kind === 'substitution') {
      const taint = substitutionTaint(part.tokens, localVars, mask, exprTaint, budget);
      pieces.push({ text: '', taint, placeholder: true });
    }
  }
  return pieces;
}

function firstTaintOfPieces(pieces) {
  for (const piece of pieces) {
    if (piece.taint !== null && piece.taint !== undefined) return piece.taint;
  }
  return null;
}

function isGithubOutputTarget(word) {
  if (word === null || word === undefined || word.type !== 'word') return false;
  if (word.parts.length !== 1) return false;
  const part = word.parts[0];
  return part.kind === 'var' && part.name === 'GITHUB_OUTPUT';
}

function parseAssignmentWord(word) {
  if (word === null || word === undefined || word.type !== 'word') return null;
  const first = word.parts[0];
  if (first === undefined || first.kind !== 'literal') return null;
  const match = /^([A-Za-z_][A-Za-z0-9_]*)(\+?)=/.exec(first.text);
  if (match === null) return null;
  return { name: match[1], appends: match[2] === '+', prefixLength: match[0].length };
}

function valuePiecesOfAssignment(word, info, localVars, mask, exprTaint, budget) {
  const rest = [];
  const first = word.parts[0];
  const remainder = first.text.slice(info.prefixLength);
  if (remainder.length > 0) rest.push(...splitLiteralWithPlaceholders(remainder, mask, exprTaint));
  for (let index = 1; index < word.parts.length; index += 1) {
    const part = word.parts[index];
    if (part.kind === 'literal') rest.push(...splitLiteralWithPlaceholders(part.text, mask, exprTaint));
    else if (part.kind === 'var') rest.push({ text: '', taint: localVars.get(part.name) ?? null, placeholder: true });
    else if (part.kind === 'substitution') rest.push({ text: '', taint: substitutionTaint(part.tokens, localVars, mask, exprTaint, budget), placeholder: true });
  }
  return rest;
}

function extractKeyAndValueTaint(pieces) {
  let key = '';
  let seenEquals = false;
  let valueTaint = null;
  for (const piece of pieces) {
    if (!seenEquals) {
      if (piece.placeholder) return null;
      const eq = piece.text.indexOf('=');
      if (eq === -1) {
        key += piece.text;
        continue;
      }
      key += piece.text.slice(0, eq);
      seenEquals = true;
      if (piece.taint !== null && piece.taint !== undefined) valueTaint = piece.taint;
    } else if (valueTaint === null && piece.taint !== null && piece.taint !== undefined) {
      valueTaint = piece.taint;
    }
  }
  if (!seenEquals) return null;
  const trimmedKey = key.trim();
  if (!OUTPUT_KEY_RE.test(trimmedKey)) return null;
  return { key: trimmedKey, taint: valueTaint };
}

function extractAllKeyAndValueTaints(pieces) {
  const lines = [[]];
  for (const piece of pieces) {
    if (piece.placeholder || !piece.text.includes('\n')) {
      lines[lines.length - 1].push(piece);
      continue;
    }
    const parts = piece.text.split('\n');
    for (let index = 0; index < parts.length; index += 1) {
      if (index > 0) lines.push([]);
      if (parts[index].length > 0) lines[lines.length - 1].push({ text: parts[index], taint: piece.taint });
    }
  }
  const results = [];
  for (const linePieces of lines) {
    const parsed = extractKeyAndValueTaint(linePieces);
    if (parsed !== null) results.push(parsed);
  }
  return results;
}

function expandPrintfPieces(formatPieces, argPiecesList, budget) {
  const normalizedFormat = formatPieces.map((piece) => (
    piece.placeholder ? piece : { ...piece, text: piece.text.replace(/\\n/g, '\n') }
  ));
  const output = [];
  let argIndex = 0;
  const formatSpec = /%(?:%|[-+ #0]*(\*|[0-9]+)?(?:\.(\*|[0-9]+))?[sbdifuxXoqeg])/g;

  do {
    const startArg = argIndex;
    for (const piece of normalizedFormat) {
      if (!spend(budget)) return output;
      if (piece.placeholder) {
        output.push(piece);
        continue;
      }
      let cursor = 0;
      formatSpec.lastIndex = 0;
      for (;;) {
        const match = formatSpec.exec(piece.text);
        if (match === null) break;
        if (match.index > cursor) output.push({ text: piece.text.slice(cursor, match.index), taint: null });
        if (match[0] === '%%') {
          output.push({ text: '%', taint: null });
        } else {
          if (match[1] === '*' && argIndex < argPiecesList.length) argIndex += 1;
          if (match[2] === '*' && argIndex < argPiecesList.length) argIndex += 1;
          const argPieces = argPiecesList[argIndex];
          argIndex += 1;
          if (argPieces !== undefined) output.push(...argPieces);
        }
        cursor = match.index + match[0].length;
      }
      if (cursor < piece.text.length) output.push({ text: piece.text.slice(cursor), taint: null });
    }
    if (argIndex === startArg) break;
  } while (argIndex < argPiecesList.length && budget.remaining > 0);

  return output;
}

function commandBaseName(word) {
  if (word === undefined || word === null || word.type !== 'word') return null;
  if (!word.parts.every((part) => part.kind === 'literal')) return null;
  const text = word.parts.map((part) => part.text).join('');
  return text.split('/').pop();
}

function dropFdPrefix(words, operatorToken) {
  const last = words[words.length - 1];
  if (last === undefined || last.end !== operatorToken.start) return null;
  if (last.parts.every((part) => part.kind === 'literal')) {
    const text = last.parts.map((p) => p.text).join('');
    if (/^[0-9]+$/.test(text)) {
      words.pop();
      return text;
    }
  }
  return null;
}

function isStdoutWriteRedir(redir) {
  return OUTPUT_WRITE_REDIRS.has(redir.operator) && (redir.fd === null || redir.fd === '1') && isGithubOutputTarget(redir.word);
}

const COMPOUND_OPENERS = new Set(['if', 'for', 'while', 'until', 'select', 'case']);
const COMPOUND_CLOSERS = new Set(['fi', 'done', 'esac']);

function isStaticWord(word, set) {
  if (word === undefined || word === null || word.type !== 'word') return false;
  if (word.hadQuote || word.hadEscape) return false;
  if (!word.parts.every((part) => part.kind === 'literal')) return false;
  return set.has(word.parts.map((part) => part.text).join(''));
}

function parseStepScript(step, diagnostics) {
  if (step.run === null || step.duplicateRun || step.duplicateEnv) return null;
  if (!GITHUB_OUTPUT_RE.test(step.run.text)) return null;
  const { shell, posix, explicit } = posixShellScope(step);
  if (!posix) return null;

  const expressions = findExpressions(step.run.text);
  const mask = maskExpressions(step.run.text, expressions);
  const lexMasked = maskHeredocBodiesForOutputs(mask.masked);
  const shellName = shell ?? (explicit || step.inContainer ? 'sh' : 'bash');
  const lexBudget = { remaining: MAX_SHELL_BUDGET };
  const tokens = lexShell(lexMasked, 0, 0, diagnostics, lexBudget, { doubleBrackets: DOUBLE_BRACKET_SHELLS.has(shellName) });

  const commands = [];
  let current = { words: [], redirs: [], conditional: false };
  let pendingRedir = null;
  let nextConditional = false;
  let compoundDepth = 0;

  function finishCommand(separator) {
    if (current.words.length > 0 || current.redirs.length > 0) {
      let opened = 0;
      let closed = 0;
      for (const word of current.words) {
        if (isStaticWord(word, COMPOUND_OPENERS)) opened += 1;
        else if (isStaticWord(word, COMPOUND_CLOSERS)) closed += 1;
        else if (!isStaticWord(word, RESERVED_PREFIXES)) break;
      }
      if (closed > 0) compoundDepth = Math.max(0, compoundDepth - closed);
      current.conditional = nextConditional || compoundDepth > 0 || opened > 0;
      commands.push(current);
      if (opened > 0) compoundDepth += opened;
    }
    nextConditional = separator !== null && CONDITIONAL_SEPARATORS.has(separator);
    current = { words: [], redirs: [], conditional: nextConditional };
    pendingRedir = null;
  }

  for (const token of tokens) {
    if (token.type === 'operator' && REDIRECTION_OPERATORS.has(token.operator)) {
      const fd = dropFdPrefix(current.words, token);
      pendingRedir = { operator: token.operator, fd };
      continue;
    }
    if (token.type === 'word') {
      if (pendingRedir !== null) {
        current.redirs.push({ operator: pendingRedir.operator, fd: pendingRedir.fd, word: token });
        pendingRedir = null;
      } else {
        current.words.push(token);
      }
      continue;
    }
    if (token.type === 'operator' && COMMAND_SEPARATORS.has(token.operator)) {
      finishCommand(token.operator);
    }
  }
  finishCommand(null);

  return { mask, commands };
}

function collectStepOutputWrites(step, parsedScript, stepId, initialTaint, resolveExpr, budget, diagnostics) {
  const writes = [];
  if (parsedScript === null) return writes;
  const { mask, commands } = parsedScript;

  const exprCache = new Map();
  const exprTaint = (found) => {
    if (exprCache.has(found)) return exprCache.get(found);
    const resolved = resolveExpr(found);
    let taint = null;
    if (resolved !== null) {
      const pos = sourcePositionAt(step.run.source, found.start);
      taint = resolved.record !== null
        ? {
          kind: 'output-ref',
          prev: resolved.record,
          refLabel: resolved.refLabel,
          line: pos.line,
          column: pos.column,
          multiline: resolved.record.multiline,
        }
        : {
          kind: 'expr',
          text: found.text.replace(/\s+/g, ' ').trim(),
          line: pos.line,
          column: pos.column,
          multiline: resolved.multiline === true,
        };
    }
    exprCache.set(found, taint);
    return taint;
  };

  const localVars = new Map(initialTaint);

  for (const command of commands) {
    if (!spend(budget)) {
      noteOutputLimit(diagnostics, budget);
      break;
    }
    let idx = 0;
    while (idx < command.words.length && isStaticWord(command.words[idx], RESERVED_PREFIXES)) idx += 1;
    const inlineAssignments = [];
    while (idx < command.words.length) {
      const info = parseAssignmentWord(command.words[idx]);
      if (info === null) break;
      inlineAssignments.push({ word: command.words[idx], info });
      idx += 1;
    }
    if (idx >= command.words.length) {
      for (const { word, info } of inlineAssignments) {
        const taint = firstTaintOfPieces(valuePiecesOfAssignment(word, info, localVars, mask, exprTaint, budget));
        if (taint !== null) localVars.set(info.name, taint);
        else if (!info.appends && !command.conditional) localVars.delete(info.name);
      }
      continue;
    }

    let name = commandBaseName(command.words[idx]);
    if (name === 'command') {
      idx += 1;
      while (idx < command.words.length && command.words[idx].parts.every((p) => p.kind === 'literal') && command.words[idx].parts.map((p) => p.text).join('').startsWith('-')) {
        idx += 1;
      }
      name = commandBaseName(command.words[idx]);
    }

    if (name !== null && ASSIGNMENT_BUILTINS.has(name)) {
      for (let argIdx = idx + 1; argIdx < command.words.length; argIdx += 1) {
        const info = parseAssignmentWord(command.words[argIdx]);
        if (info === null) continue;
        const taint = firstTaintOfPieces(valuePiecesOfAssignment(command.words[argIdx], info, localVars, mask, exprTaint, budget));
        if (taint !== null) localVars.set(info.name, taint);
        else if (!info.appends && !command.conditional) localVars.delete(info.name);
      }
      continue;
    }

    const writesGithubOutput = command.redirs.some(isStdoutWriteRedir);
    if (!writesGithubOutput) continue;

    // Inline assignments only apply for this single command.
    const cmdVars = inlineAssignments.length === 0 ? localVars : new Map(localVars);
    for (const { word, info } of inlineAssignments) {
      const taint = firstTaintOfPieces(valuePiecesOfAssignment(word, info, cmdVars, mask, exprTaint, budget));
      if (taint !== null) cmdVars.set(info.name, taint);
      else if (!info.appends) cmdVars.delete(info.name);
    }

    const args = command.words.slice(idx + 1);
    let parsedList = [];
    if (name === 'echo') {
      let argIdx = 0;
      while (argIdx < args.length && args[argIdx].parts.every((p) => p.kind === 'literal') && ECHO_FLAGS.has(args[argIdx].parts.map((p) => p.text).join(''))) {
        argIdx += 1;
      }
      const pieces = [];
      for (let pos = argIdx; pos < args.length; pos += 1) {
        if (pos > argIdx) pieces.push({ text: ' ', taint: null });
        pieces.push(...wordPieces(args[pos], cmdVars, mask, exprTaint, budget));
      }
      parsedList = extractAllKeyAndValueTaints(pieces);
    } else if (name === 'printf') {
      let argIdx = 0;
      if (argIdx < args.length && args[argIdx].parts.every((p) => p.kind === 'literal') && args[argIdx].parts.map((p) => p.text).join('') === '--') {
        argIdx += 1;
      }
      if (argIdx < args.length) {
        const formatPieces = wordPieces(args[argIdx], cmdVars, mask, exprTaint, budget);
        const argPiecesList = args.slice(argIdx + 1).map((word) => wordPieces(word, cmdVars, mask, exprTaint, budget));
        parsedList = extractAllKeyAndValueTaints(expandPrintfPieces(formatPieces, argPiecesList, budget));
      }
    }

    if (parsedList.length === 0) continue;
    const origOffset = mask.toOriginal(command.words[idx].start);
    const pos = sourcePositionAt(step.run.source, origOffset);
    const truncated = command.redirs.some((redir) => redir.operator === '>' && (redir.fd === null || redir.fd === '1') && isGithubOutputTarget(redir.word));
    for (const parsed of parsedList) {
      writes.push({
        stepId,
        outputName: parsed.key,
        lowerName: parsed.key.toLowerCase(),
        line: pos.line,
        column: pos.column,
        taint: parsed.taint,
        conditional: command.conditional,
        truncated,
      });
    }
  }

  return writes;
}

function readNeeds(node, budget) {
  const needs = new Set();
  for (const entry of mapEntries(node, 'needs')) {
    if (!spend(budget)) return needs;
    const value = resolveNode(entry.value);
    if (value === null) continue;
    if (value.kind === 'scalar') {
      const text = value.value.trim().toLowerCase();
      if (text !== '') needs.add(text);
    } else if (value.kind === 'seq') {
      for (const item of value.items) {
        if (!spend(budget)) return needs;
        const scalar = scalarNode(item);
        const text = scalar?.value.trim().toLowerCase() ?? '';
        if (text !== '') needs.add(text);
      }
    }
  }
  return needs;
}

function readJobOutputs(yaml, node, budget) {
  const outputs = [];
  for (const entry of mapEntries(node, 'outputs')) {
    if (!spend(budget)) return outputs;
    const map = resolveNode(entry.value);
    if (map === null || map.kind !== 'map') continue;
    for (const outputEntry of map.entries) {
      if (!spend(budget)) return outputs;
      const key = scalarNode(outputEntry.key);
      const value = scalarNode(outputEntry.value);
      if (key === null || key.value === '' || value === null) continue;
      const pos = yaml.position(outputEntry.key.start);
      outputs.push({
        name: key.value,
        lowerName: key.value.toLowerCase(),
        value: value.value,
        node: value,
        line: pos.line,
        column: pos.column,
      });
    }
  }
  return outputs;
}

/**
 * Pair model.steps with their YAML step id, job needs and job outputs by
 * walking model.yaml in the same order workflow-steps.mjs uses.
 */
function readJobsStructure(model, budget, diagnostics) {
  const { yaml } = model;
  const jobs = [];
  const seenJobMaps = new Set();
  let stepCursor = 0;

  function takeSteps(entries) {
    const paired = [];
    for (const entry of entries) {
      if (!spend(budget)) {
        noteOutputLimit(diagnostics, budget);
        return paired;
      }
      const list = resolveNode(entry.value);
      if (list === null || list.kind !== 'seq') continue;
      for (const item of list.items) {
        if (!spend(budget)) {
          noteOutputLimit(diagnostics, budget);
          return paired;
        }
        const stepMap = resolveNode(item);
        if (stepMap === null || stepMap.kind !== 'map') continue;
        const modelStep = model.steps[stepCursor];
        if (modelStep === undefined) break;
        const itemLine = yaml.position(item.start).line;
        if (modelStep.startLine !== itemLine) continue;
        stepCursor += 1;
        const idEntries = mapEntries(stepMap, 'id');
        const idNode = idEntries.length === 0 ? null : scalarNode(idEntries[idEntries.length - 1].value);
        const stepId = idNode === null ? null : idNode.value.trim();
        paired.push({
          model: modelStep,
          id: stepId === '' ? null : stepId,
          lowerId: stepId === null || stepId === '' ? null : stepId.toLowerCase(),
        });
      }
    }
    return paired;
  }

  for (const root of [...yaml.documents, ...yaml.strays]) {
    if (root.kind !== 'map') continue;
    for (const jobsEntry of mapEntries(root, 'jobs')) {
      if (!spend(budget)) {
        noteOutputLimit(diagnostics, budget);
        return jobs;
      }
      const jobsNode = resolveNode(jobsEntry.value);
      if (jobsNode === null || jobsNode.kind !== 'map' || seenJobMaps.has(jobsNode)) continue;
      seenJobMaps.add(jobsNode);
      for (const jobEntry of jobsNode.entries) {
        if (!spend(budget)) {
          noteOutputLimit(diagnostics, budget);
          return jobs;
        }
        const jobName = scalarNode(jobEntry.key)?.value ?? '';
        const jobBody = resolveNode(jobEntry.value);
        if (jobBody === null || jobBody.kind !== 'map') continue;
        jobs.push({
          name: jobName,
          lowerId: jobName.toLowerCase(),
          needs: readNeeds(jobBody, budget),
          outputs: readJobOutputs(yaml, jobBody, budget),
          steps: takeSteps(mapEntries(jobBody, 'steps')),
        });
      }
    }
    for (const runs of mapEntries(root, 'runs')) {
      const steps = takeSteps(mapEntries(runs.value, 'steps'));
      if (steps.length > 0) jobs.push({ name: '', lowerId: '', needs: new Set(), outputs: [], steps });
    }
    const rootSteps = takeSteps(mapEntries(root, 'steps'));
    if (rootSteps.length > 0) jobs.push({ name: '', lowerId: '', needs: new Set(), outputs: [], steps: rootSteps });
  }

  return jobs;
}

/**
 * Walk a taint record chain backwards and return deduplicated related evidence
 * in chronological order (origin -> writes -> job outputs).
 */
export function buildOutputEvidence(record, filePath) {
  const chain = [];
  const visited = new Set();
  let current = record;
  let hops = 0;

  while (current !== null && current !== undefined && hops < MAX_EVIDENCE_LINKS) {
    if (visited.has(current)) break;
    visited.add(current);
    hops += 1;

    if (current.kind === 'job-output') {
      chain.push({
        file: filePath,
        line: current.line,
        column: current.column,
        message: `job output "${current.jobId}.${current.outputName}" forwarding evidence`,
        kind: 'actions/job-output',
      });
      current = current.source;
    } else if (current.kind === 'step-output') {
      chain.push({
        file: filePath,
        line: current.writeLine,
        column: current.writeColumn,
        message: `step output "${current.outputName}" written to GITHUB_OUTPUT`,
        kind: 'actions/output-write',
      });
      current = current.source;
    } else if (current.kind === 'env-from-output') {
      chain.push({
        file: filePath,
        line: current.line,
        column: current.column,
        message: 'step env assignment evidence',
        kind: 'actions/env-assignment',
      });
      current = current.prev;
    } else if (current.kind === 'output-ref') {
      current = current.prev;
    } else if (current.kind === 'env') {
      chain.push({
        file: filePath,
        line: current.line,
        column: current.column,
        message: 'step env assignment evidence',
        kind: 'actions/env-assignment',
      });
      break;
    } else if (current.kind === 'expr') {
      chain.push({
        file: filePath,
        line: current.line,
        column: current.column,
        message: 'untrusted expression input evidence',
        kind: 'actions/untrusted-input',
      });
      break;
    } else {
      break;
    }
  }

  chain.reverse();
  const seen = new Set();
  return chain.filter((entry) => {
    const key = `${entry.kind}|${entry.line}|${entry.column}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function resolveEnvOutputTaint(step, stepOutputs, jobOutputs, allowedNeeds, budget) {
  const envOutputTaint = new Map();
  const envOutputList = [];
  const seen = new Set();
  const emptyEnv = new Map();
  for (const entry of step.env) {
    const lowerName = entry.name.toLowerCase();
    if (seen.has(lowerName)) continue;
    seen.add(lowerName);
    if (step.scope.get(lowerName)?.untrusted) continue;
    const refs = findExpressions(entry.value);
    for (const found of refs) {
      // A step env block cannot read sibling keys from the same mapping.
      const resolved = resolveOutputTaint(found.text, step.scope, stepOutputs, jobOutputs, allowedNeeds, emptyEnv, budget);
      if (resolved !== null && resolved.record !== null) {
        const record = {
          kind: 'env-from-output',
          name: entry.name,
          line: entry.line,
          column: entry.column,
          prev: resolved.record,
          refLabel: resolved.refLabel,
          multiline: resolved.record.multiline,
        };
        envOutputTaint.set(lowerName, record);
        envOutputList.push({ entry, record });
        break;
      }
    }
  }
  return { envOutputTaint, envOutputList };
}

function stepInitialShellTaint(step, envOutputTaint) {
  const initial = new Map();
  for (const entry of step.env) {
    const lowerName = entry.name.toLowerCase();
    if (initial.has(entry.name)) continue;
    if (step.scope.get(lowerName)?.untrusted) {
      const desc = findExpressions(entry.value).map((found) => describeExpression(found.text, step.scope));
      initial.set(entry.name, {
        kind: 'env',
        name: entry.name,
        line: entry.line,
        column: entry.column,
        multiline: desc.some((item) => item.multiline),
      });
    } else if (envOutputTaint.has(lowerName)) {
      initial.set(entry.name, envOutputTaint.get(lowerName));
    }
  }
  return initial;
}

function analyzeJobSteps(job, jobOutputs, parsedScripts, budget, diagnostics, recordStep) {
  const stepOutputs = new Map();
  let stepOutputCount = 0;
  for (const paired of job.steps) {
    const step = paired.model;
    const { envOutputTaint, envOutputList } = resolveEnvOutputTaint(step, stepOutputs, jobOutputs, job.needs, budget);
    if (recordStep !== null) recordStep(paired, stepOutputs, envOutputTaint, envOutputList);

    if (paired.lowerId === null) continue;
    let parsedScript = parsedScripts.get(step);
    if (parsedScript === undefined) {
      parsedScript = parseStepScript(step, diagnostics);
      parsedScripts.set(step, parsedScript);
    }
    if (parsedScript === null) continue;
    const initialTaint = stepInitialShellTaint(step, envOutputTaint);
    const writes = collectStepOutputWrites(
      step,
      parsedScript,
      paired.id,
      initialTaint,
      (found) => resolveOutputTaint(found.text, step.scope, stepOutputs, jobOutputs, job.needs, envOutputTaint, budget),
      budget,
      diagnostics,
    );
    if (writes.length === 0) continue;

    let map = stepOutputs.get(paired.lowerId);
    if (map === undefined) {
      map = new Map();
      stepOutputs.set(paired.lowerId, map);
    }
    for (const write of writes) {
      if (write.taint === null) {
        if (write.truncated && !write.conditional) map.delete(write.lowerName);
        continue;
      }
      if (!map.has(write.lowerName)) {
        if (stepOutputCount >= MAX_TAINTED_OUTPUTS) {
          noteOutputLimit(diagnostics, budget);
          break;
        }
        stepOutputCount += 1;
      }
      map.set(write.lowerName, {
        kind: 'step-output',
        stepId: write.stepId,
        outputName: write.outputName,
        writeLine: write.line,
        writeColumn: write.column,
        source: write.taint,
        multiline: write.taint.multiline === true,
      });
    }
  }
  return stepOutputs;
}

/**
 * Analyze step and job outputs for a workflow model.
 *
 * Uses bounded monotone fixed-point iteration so circular `needs` graphs
 * terminate deterministically in at most MAX_PROPAGATION_PASSES passes.
 */
export function analyzeWorkflowOutputs(model, filePath) {
  const diagnostics = [];
  const budget = { remaining: MAX_OUTPUT_WORK, truncated: false };
  const parsedScripts = new WeakMap();
  let jobOutputCount = 0;
  const jobs = readJobsStructure(model, budget, diagnostics);
  const jobOutputs = new Map();
  const hasAnyJobOutputs = jobs.some((job) => job.outputs.length > 0 && job.lowerId !== '');
  const maxPasses = hasAnyJobOutputs ? Math.min(jobs.length + 1, MAX_PROPAGATION_PASSES) : 0;

  for (let pass = 0; pass < maxPasses; pass += 1) {
    let changed = false;
    for (const job of jobs) {
      if (!spend(budget)) {
        noteOutputLimit(diagnostics, budget);
        break;
      }
      const stepOutputs = analyzeJobSteps(job, jobOutputs, parsedScripts, budget, diagnostics, null);
      if (job.lowerId === '' || job.outputs.length === 0) continue;

      let outMap = jobOutputs.get(job.lowerId);
      for (const output of job.outputs) {
        if (outMap?.has(output.lowerName)) continue;
        for (const found of findExpressions(output.value)) {
          const resolved = resolveOutputTaint(found.text, model.scope, stepOutputs, jobOutputs, job.needs, new Map(), budget);
          if (resolved === null) continue;
          if (jobOutputCount >= MAX_TAINTED_OUTPUTS) {
            noteOutputLimit(diagnostics, budget);
            break;
          }
          if (outMap === undefined) {
            outMap = new Map();
            jobOutputs.set(job.lowerId, outMap);
          }
          const source = resolved.record !== null
            ? resolved.record
            : {
              kind: 'expr',
              text: found.text.replace(/\s+/g, ' ').trim(),
              line: model.yaml.position(scalarOffset(output.node, found.start)).line,
              column: model.yaml.position(scalarOffset(output.node, found.start)).column,
              multiline: resolved.multiline === true,
            };
          outMap.set(output.lowerName, {
            kind: 'job-output',
            jobId: job.name,
            outputName: output.name,
            line: output.line,
            column: output.column,
            source,
            multiline: source.multiline === true,
          });
          jobOutputCount += 1;
          changed = true;
          break;
        }
      }
    }
    if (!changed || budget.truncated) break;
    if (pass === maxPasses - 1 && hasAnyJobOutputs) {
      noteOutputLimit(diagnostics, budget);
    }
  }

  // Final pass with converged jobOutputs collects consumer env taint and direct
  // run: output interpolation findings.
  const envTaintByStep = new WeakMap();
  const runFindings = [];
  const seenRunOffsets = new Set();

  for (const job of jobs) {
    analyzeJobSteps(job, jobOutputs, parsedScripts, budget, diagnostics, (paired, stepOutputs, envOutputTaint, envOutputList) => {
      const step = paired.model;
      if (envOutputList.length > 0) envTaintByStep.set(step, envOutputList);
      if (step.run === null || step.duplicateRun) return;
      const expressions = findExpressions(step.run.text);
      if (expressions.length === 0) return;
      const lines = step.run.node.lines ?? scriptLines(step.run.text);
      step.run.node.lines = lines;
      let lineCursor = 0;

      for (const found of expressions) {
        while (lineCursor + 1 < lines.length && lines[lineCursor + 1].start <= found.start) lineCursor += 1;
        // Skip direct untrusted expressions owned by actions/script-injection.
        if (describeExpression(found.text, step.scope).untrusted) continue;
        const refs = extractOutputRefs(found.text, budget);
        let matched = null;
        for (const ref of refs) {
          if (ref.kind === 'step') {
            const record = resolveWildcard(stepOutputs.get(ref.stepId), ref.outputName);
            if (record !== null) {
              matched = { record, label: `steps.${record.stepId}.outputs.${record.outputName}` };
              break;
            }
          } else if (ref.kind === 'job' && job.needs.has(ref.jobId)) {
            const record = resolveWildcard(jobOutputs.get(ref.jobId), ref.outputName);
            if (record !== null) {
              matched = { record, label: `needs.${record.jobId}.outputs.${record.outputName}` };
              break;
            }
          } else if (ref.kind === 'env') {
            const envRecord = resolveWildcard(envOutputTaint, ref.name);
            if (envRecord !== null) {
              matched = { record: envRecord, label: `env.${ref.name}` };
              break;
            }
          }
        }
        if (matched === null) continue;
        if (lines[lineCursor].comment && !matched.record.multiline) continue;
        const offset = scalarOffset(step.run.node, found.start);
        if (seenRunOffsets.has(offset)) continue;
        seenRunOffsets.add(offset);
        const startPos = model.yaml.position(offset);
        const endPos = model.yaml.position(scalarOffset(step.run.node, found.end));
        const related = buildOutputEvidence(matched.record, filePath);
        related.push({
          file: filePath,
          line: startPos.line,
          column: startPos.column,
          message: `unsafe use of "${matched.label}" evidence`,
          kind: 'actions/unsafe-use',
        });
        runFindings.push({
          line: startPos.line,
          column: startPos.column,
          endLine: endPos.line,
          endColumn: endPos.column,
          message: `Untrusted output "${matched.label}" is interpolated directly into a shell script. Assign it to env: and use the quoted shell variable instead.`,
          related,
        });
      }
    });
  }

  runFindings.sort((left, right) => left.line - right.line || left.column - right.column);
  return {
    diagnostics,
    runFindings,
    stepEnvTaint(step) {
      return envTaintByStep.get(step) ?? [];
    },
  };
}

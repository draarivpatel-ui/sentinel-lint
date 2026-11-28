/**
 * POSIX-like shell lexical analysis for step-local expression taint.
 *
 * The module scans text only. It never executes a command, resolves a program,
 * expands a variable or reads a file. It is deliberately small, but it models
 * the shell features that change security meaning: quotes, comments,
 * continuations, command substitutions, assignments, simple pipelines and
 * here-document bodies.
 */

const VARIABLE_START = /[A-Za-z_]/;
const VARIABLE_PART = /[A-Za-z0-9_]/;
const POSIX_SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh']);
const ASSIGNMENT_BUILTINS = new Set(['export', 'readonly', 'declare', 'local']);
const REDIRECTION_OPERATORS = new Set(['<', '>', '>>', '<<', '<<-', '>|', '<>']);
const SEPARATOR_OPERATORS = new Set(['newline', ';', ';;', '&', '&&', '||', '(', ')']);
const RESERVED_COMMAND_PREFIXES = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'time', '{']);
const COMPOUND_HEREDOC_TERMINATORS = new Set(['}', 'done', 'fi', 'esac']);
const MAX_COMMAND_CANDIDATES = 8;
const MAX_FRAME_STACK = 256;
const WRAPPER_COMMANDS = new Set(['command', 'env', 'nice', 'sudo']);

function isVariableStart(char) {
  return char !== undefined && VARIABLE_START.test(char);
}

function isVariablePart(char) {
  return char !== undefined && VARIABLE_PART.test(char);
}

function makeLiteral(text, start, end) {
  return { kind: 'literal', text, start, end };
}

function renderedWord(word) {
  let text = '';
  for (const part of word.parts) {
    if (part.kind === 'literal') text += part.text;
    else text += '\u0000';
  }
  return text;
}

function isLiteralWord(word, value) {
  return word.parts.every((part) => part.kind === 'literal') && renderedWord(word) === value;
}

function staticWordText(word) {
  if (typeof word === 'string') return word;
  if (word === undefined || word === null) return null;
  return word.parts.every((part) => part.kind === 'literal') ? renderedWord(word) : null;
}

function unquotedShellWord(word, values) {
  return word !== undefined &&
    word !== null &&
    word.type === 'word' &&
    word.hadQuote !== true &&
    word.hadEscape !== true &&
    values.has(staticWordText(word));
}

/**
 * Parse a shell assignment word. Quotes have already been removed by the
 * lexer, which is correct because they are not part of the assignment name.
 */
export function assignmentInfo(word) {
  if (typeof word !== 'string' && (!word || word.type !== 'word')) return null;
  const rendered = typeof word === 'string' ? word : renderedWord(word);
  const match = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(rendered);
  if (match === null) return null;
  return { name: match[1], word };
}

function captureCommandSubstitution(text, dollarIndex, baseOffset, budget = null) {
  let cursor = dollarIndex + 2;
  let depth = 1;
  let quote = null;
  let escaped = false;
  const innerStart = cursor;

  while (cursor < text.length) {
    if (!spendBudget(budget)) return null;
    const char = text[cursor];
    if (quote !== null) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\' && quote !== "'") {
        escaped = true;
      } else if (char === quote) {
        quote = null;
      }
      cursor += 1;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      cursor += 1;
      continue;
    }
    if (char === '\\') {
      cursor += char === '\n' ? 1 : 2;
      continue;
    }
    if (char === '(') {
      depth += 1;
      cursor += 1;
      continue;
    }
    if (char === ')') {
      depth -= 1;
      if (depth === 0) {
        return {
          inner: text.slice(innerStart, cursor),
          innerStart: baseOffset + innerStart,
          endIndex: cursor + 1,
        };
      }
      cursor += 1;
      continue;
    }
    cursor += 1;
  }
  return null;
}

function captureBacktickSubstitution(text, tickIndex, baseOffset, budget = null) {
  let cursor = tickIndex + 1;
  const innerStart = cursor;
  while (cursor < text.length) {
    if (!spendBudget(budget)) return null;
    if (text[cursor] === '\\') {
      cursor += 2;
      continue;
    }
    if (text[cursor] === '`') {
      return {
        inner: text.slice(innerStart, cursor),
        innerStart: baseOffset + innerStart,
        endIndex: cursor + 1,
      };
    }
    cursor += 1;
  }
  return null;
}

function captureBracedVariable(text, dollarIndex, budget = null) {
  if (!text.startsWith('${', dollarIndex)) return null;
  const nameStart = dollarIndex + 2;
  if (!isVariableStart(text[nameStart]) || !spendBudget(budget)) return null;
  let cursor = nameStart + 1;
  while (isVariablePart(text[cursor])) {
    if (!spendBudget(budget)) return null;
    cursor += 1;
  }
  const name = text.slice(nameStart, cursor);
  let depth = 1;
  let quote = null;
  let escaped = false;
  while (cursor < text.length) {
    if (!spendBudget(budget)) return null;
    const char = text[cursor];
    if (quote !== null) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\') {
        escaped = true;
      } else if (char === quote) {
        quote = null;
      }
      cursor += 1;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      cursor += 1;
      continue;
    }
    if (text.startsWith('${', cursor)) {
      depth += 1;
      cursor += 2;
      continue;
    }
    if (char === '}') {
      depth -= 1;
      if (depth === 0) {
        return { name, endIndex: cursor + 1 };
      }
    }
    cursor += 1;
  }
  return null;
}

function captureSimpleVariable(text, dollarIndex, budget = null) {
  const nameStart = dollarIndex + 1;
  if (!isVariableStart(text[nameStart]) || !spendBudget(budget)) return null;
  let cursor = nameStart + 1;
  while (isVariablePart(text[cursor])) {
    if (!spendBudget(budget)) return null;
    cursor += 1;
  }
  return { name: text.slice(nameStart, cursor), endIndex: cursor };
}

function pushOperator(tokens, operator, start, end) {
  tokens.push({ type: 'operator', operator, start, end });
}

function spendBudget(budget, amount = 1) {
  if (budget === null || budget === undefined) return true;
  if (budget.remaining < amount) {
    budget.remaining = 0;
    return false;
  }
  budget.remaining -= amount;
  return true;
}

function noteWorkLimit(diagnostics, budget) {
  if (budget !== null && budget !== undefined && budget.truncated === true) return;
  if (budget !== null && budget !== undefined) budget.truncated = true;
  if (!diagnostics.some((entry) => entry.code === 'shell-parser-work-limit')) {
    diagnostics.push({ code: 'shell-parser-work-limit', message: 'shell parser work limit reached; later shell text was not analyzed' });
  }
}

function chargeAnalysisWork(context, amount = 1) {
  if (spendBudget(context.budget, amount)) return true;
  noteWorkLimit(context.diagnostics, context.budget);
  return false;
}

/**
 * Lex POSIX-like shell source. Offsets are zero-based positions in the
 * original script passed by the caller; recursive command substitutions use
 * the same coordinate system.
 */
export function lexShell(input, baseOffset = 0, depth = 0, diagnostics = [], budget = null) {
  const text = String(input);
  if (budget === null) budget = { remaining: 50000 };
  const tokens = [];
  let index = 0;
  let quote = null;
  let current = null;

  function ensureWord() {
    if (current === null) {
      current = { type: 'word', start: baseOffset + index, end: baseOffset + index, parts: [], hadQuote: false, hadEscape: false };
    }
    return current;
  }

  function addLiteral(literal, start, end) {
    if (literal.length === 0) return;
    const word = ensureWord();
    const last = word.parts[word.parts.length - 1];
    if (last !== undefined && last.kind === 'literal') {
      last.text += literal;
      last.end = baseOffset + end;
    } else {
      word.parts.push(makeLiteral(literal, baseOffset + start, baseOffset + end));
    }
    word.end = baseOffset + end;
  }

  function addPart(part) {
    const word = ensureWord();
    word.parts.push(part);
    word.end = part.end;
  }

  function finishWord() {
    if (current === null) return;
    current.text = renderedWord(current);
    tokens.push(current);
    current = null;
  }

  function atWordStart() {
    return current === null || current.parts.length === 0;
  }

  while (index < text.length) {
    if (!spendBudget(budget)) {
      noteWorkLimit(diagnostics, budget);
      break;
    }
    const char = text[index];

    if (quote === "'" && char !== "'") {
      addLiteral(char, index, index + 1);
      index += 1;
      continue;
    }

    if (char === '\\' && quote !== "'") {
      if (text[index + 1] === '\n') {
        index += 2;
        continue;
      }
      if (index + 1 < text.length) {
        ensureWord().hadEscape = true;
        addLiteral(text[index + 1], index, index + 2);
        index += 2;
        continue;
      }
      addLiteral('\\', index, index + 1);
      index += 1;
      continue;
    }

    if (char === "'" && quote !== '"') {
      const word = ensureWord();
      word.hadQuote = true;
      quote = quote === "'" ? null : "'";
      index += 1;
      continue;
    }

    if (char === '"' && quote !== "'") {
      const word = ensureWord();
      word.hadQuote = true;
      quote = quote === '"' ? null : '"';
      index += 1;
      continue;
    }

    if (quote === null && (char === ' ' || char === '\t' || char === '\r')) {
      finishWord();
      index += 1;
      continue;
    }

    if (quote === null && char === '\n') {
      finishWord();
      pushOperator(tokens, 'newline', baseOffset + index, baseOffset + index + 1);
      index += 1;
      continue;
    }

    if (quote === null && char === '#' && atWordStart()) {
      while (index < text.length && text[index] !== '\n') index += 1;
      continue;
    }

    if (quote === null) {
      const two = text.slice(index, index + 2);
      const three = text.slice(index, index + 3);
      if (three === '<<-') {
        finishWord();
        pushOperator(tokens, '<<-', baseOffset + index, baseOffset + index + 3);
        index += 3;
        continue;
      }
      if (two === '&&' || two === '||' || two === '>>' || two === '<<' || two === ';;' || two === '>|' || two === '<>') {
        finishWord();
        pushOperator(tokens, two, baseOffset + index, baseOffset + index + 2);
        index += 2;
        continue;
      }
      if (char === ';' || char === '&' || char === '|' || char === '<' || char === '>' || char === '(' || char === ')') {
        finishWord();
        pushOperator(tokens, char, baseOffset + index, baseOffset + index + 1);
        index += 1;
        continue;
      }
    }

    if (char === '$' && quote !== "'") {
      if (text.startsWith('$(', index)) {
        const capture = captureCommandSubstitution(text, index, baseOffset, budget);
        if (capture !== null) {
          if (depth >= 8) {
            diagnostics.push({ code: 'shell-parser-depth-limit', message: 'shell parser recursion limit reached; nested command substitution was not analyzed' });
          } else {
            const innerTokens = lexShell(capture.inner, capture.innerStart, depth + 1, diagnostics, budget);
            addPart({
              kind: 'substitution',
              start: baseOffset + index,
              end: baseOffset + capture.endIndex,
              quoted: quote === '"' ? 'double' : 'unquoted',
              tokens: innerTokens,
            });
          }
          index = capture.endIndex;
          continue;
        }
      }

      if (text.startsWith('${', index)) {
        const capture = captureBracedVariable(text, index, budget);
        if (capture !== null) {
          addPart({
            kind: 'var',
            name: capture.name,
            start: baseOffset + index,
            end: baseOffset + capture.endIndex,
            quoted: quote === '"' ? 'double' : 'unquoted',
            braced: true,
          });
          index = capture.endIndex;
          continue;
        }
      }

      const simple = captureSimpleVariable(text, index, budget);
      if (simple !== null) {
        addPart({
          kind: 'var',
          name: simple.name,
          start: baseOffset + index,
          end: baseOffset + simple.endIndex,
          quoted: quote === '"' ? 'double' : 'unquoted',
          braced: false,
        });
        index = simple.endIndex;
        continue;
      }

      const next = text[index + 1];
      if (next === '$' || (next !== undefined && /[0-9?@*#%!-]/.test(next))) {
        addLiteral(`$${next}`, index, index + 2);
        index += 2;
        continue;
      }
    }

    if (char === '`' && quote !== "'") {
      const capture = captureBacktickSubstitution(text, index, baseOffset, budget);
      if (capture !== null) {
        if (depth >= 8) {
          diagnostics.push({ code: 'shell-parser-depth-limit', message: 'shell parser recursion limit reached; nested command substitution was not analyzed' });
        } else {
          const innerTokens = lexShell(capture.inner, capture.innerStart, depth + 1, diagnostics, budget);
          addPart({
            kind: 'substitution',
            start: baseOffset + index,
            end: baseOffset + capture.endIndex,
            quoted: quote === '"' ? 'double' : 'unquoted',
            tokens: innerTokens,
          });
        }
        index = capture.endIndex;
        continue;
      }
    }

    addLiteral(char, index, index + 1);
    index += 1;
  }

  finishWord();
  return tokens;
}

function lineMap(text) {
  const lines = [];
  let start = 0;
  for (let index = 0; index <= text.length; index += 1) {
    if (index === text.length || text[index] === '\n') {
      lines.push({ text: text.slice(start, index), start, end: index });
      start = index + 1;
    }
  }
  return lines;
}

function dropRedirectionFdPrefix(command, operatorToken) {
  const last = command.words[command.words.length - 1];
  if (last === undefined || last.end !== operatorToken.start) return;
  const text = staticWordText(last);
  if (text !== null && /^[0-9]+$/.test(text)) command.words.pop();
}

function compoundHeredocOwner(words) {
  if (words.length === 0) return true;
  const first = words.find((word) => assignmentInfo(word) === null);
  return first !== undefined && unquotedShellWord(first, COMPOUND_HEREDOC_TERMINATORS);
}

function parseHeredocLine(lineText, budget = null, diagnostics = []) {
  const tokens = lexShell(lineText, 0, 0, diagnostics, budget);
  const commands = [];
  let current = { words: [], heredocs: [], pipesToNext: false };
  let pendingRedirection = null;

  function finish(pipesToNext) {
    current.pipesToNext = pipesToNext;
    if (current.words.length > 0 || current.heredocs.length > 0) commands.push(current);
    current = { words: [], heredocs: [], pipesToNext: false };
    pendingRedirection = null;
  }

  for (const token of tokens) {
    if (token.type === 'operator' && REDIRECTION_OPERATORS.has(token.operator)) {
      dropRedirectionFdPrefix(current, token);
      pendingRedirection = token;
      continue;
    }
    if (token.type === 'word') {
      if (pendingRedirection !== null) {
        if (pendingRedirection.operator === '<<' || pendingRedirection.operator === '<<-') {
          const delimiter = staticWordText(token);
          const hereString = lineText.slice(pendingRedirection.start, pendingRedirection.start + 3) === '<<<';
          if (delimiter !== null && delimiter.length > 0 && !hereString) {
            current.heredocs.push({
              operatorIndex: pendingRedirection.start,
              delimiter,
              quoted: token.hadQuote === true || token.hadEscape === true,
              stripTabs: pendingRedirection.operator === '<<-',
            });
          }
        }
        pendingRedirection = null;
        continue;
      }
      current.words.push(token);
      continue;
    }
    if (token.type !== 'operator') continue;
    if (token.operator === '|') {
      finish(true);
      continue;
    }
    if (['newline', ';', ';;', '&', '&&', '||', '(', ')'].includes(token.operator)) {
      finish(false);
    }
  }
  finish(false);

  for (const command of commands) command.classification = classifyCommand(command.words);
  const feeds = new Array(commands.length).fill(false);
  for (let index = commands.length - 1; index >= 0; index -= 1) {
    const classification = commands[index].classification;
    const shellAt = classification.candidateCapHit === true || classification.candidates.some((candidate) => (
      candidate.commandName === null || POSIX_SHELLS.has(candidate.baseName)
    ));
    feeds[index] = shellAt || (commands[index].pipesToNext && index + 1 < commands.length && feeds[index + 1]);
  }

  const parsed = [];
  for (let commandIndex = 0; commandIndex < commands.length; commandIndex += 1) {
    for (const heredoc of commands[commandIndex].heredocs) {
      const shellFed = feeds[commandIndex] || compoundHeredocOwner(commands[commandIndex].words);
      parsed.push({ ...heredoc, shellFed });
    }
  }
  return parsed;
}

function pipelineFeedsPosixShell(commandText) {
  return parseHeredocLine(commandText).some((heredoc) => heredoc.shellFed);
}

function extractHeredocs(script, budget = null, diagnostics = []) {
  const lines = lineMap(script);
  const heredocs = [];
  const skipLines = new Set();

  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    if (skipLines.has(lineIndex)) continue;
    const line = lines[lineIndex];
    if (!line.text.includes('<<')) continue;
    const operators = parseHeredocLine(line.text, budget, diagnostics);
    if (operators.length === 0) continue;

    let nextBodyLine = lineIndex + 1;
    let furthestMaskEndLine = lineIndex;
    for (const operator of operators) {
      let closeIndex = lines.length;
      for (let cursor = nextBodyLine; cursor < lines.length; cursor += 1) {
        const candidate = lines[cursor].text;
        const comparable = operator.stripTabs ? candidate.replace(/^\t+/, '') : candidate;
        if (comparable === operator.delimiter) {
          closeIndex = cursor;
          break;
        }
      }

      const bodyStartLine = nextBodyLine;
      const maskEndLine = closeIndex < lines.length ? closeIndex : lines.length - 1;
      const bodyStart = bodyStartLine < lines.length ? lines[bodyStartLine].start : script.length;
      const contentEnd = closeIndex < lines.length ? lines[closeIndex].start : script.length;
      const maskEnd = maskEndLine < lines.length ? lines[maskEndLine].end : script.length;
      for (let skip = bodyStartLine; skip <= maskEndLine; skip += 1) skipLines.add(skip);
      heredocs.push({
        delimiter: operator.delimiter,
        expands: !operator.quoted,
        commandLine: lineIndex,
        operatorStart: line.start + operator.operatorIndex,
        commandText: line.text,
        shellFed: operator.shellFed,
        bodyStart,
        contentEnd,
        maskStart: bodyStart,
        maskEnd,
      });
      furthestMaskEndLine = Math.max(furthestMaskEndLine, maskEndLine);
      nextBodyLine = closeIndex < lines.length ? closeIndex + 1 : lines.length;
    }
    lineIndex = Math.max(lineIndex, furthestMaskEndLine);
  }
  return heredocs;
}

function maskHeredocBodies(script, heredocs) {
  const chars = script.split('');
  for (const heredoc of heredocs) {
    for (let index = heredoc.maskStart; index < heredoc.maskEnd; index += 1) {
      if (chars[index] !== '\n') chars[index] = ' ';
    }
  }
  return chars.join('');
}

function collectFunctionBodyWords(tokens) {
  const marked = new Set();
  const wordText = (token) => (token !== undefined && token.type === 'word' ? staticWordText(token) : null);
  const newline = (token) => token !== undefined && token.type === 'operator' && token.operator === 'newline';
  const unquotedWord = (token, value) => (
    token !== undefined &&
    token.type === 'word' &&
    token.hadQuote !== true &&
    token.hadEscape !== true &&
    staticWordText(token) === value
  );
  for (let index = 0; index < tokens.length; index += 1) {
    if (tokens[index].type !== 'word') continue;
    const name = wordText(tokens[index]);
    let cursor = -1;
    if (name === 'function') {
      cursor = index + 1;
      while (newline(tokens[cursor])) cursor += 1;
      if (wordText(tokens[cursor]) === null) continue;
      cursor += 1;
      if (tokens[cursor]?.operator === '(' && tokens[cursor + 1]?.operator === ')') cursor += 2;
    } else if (
      name !== null &&
      /^[A-Za-z_][A-Za-z0-9_]*$/.test(name) &&
      tokens[index + 1]?.operator === '(' &&
      tokens[index + 2]?.operator === ')'
    ) {
      cursor = index + 3;
    }
    if (cursor === -1) continue;
    while (newline(tokens[cursor])) cursor += 1;
    if (!unquotedWord(tokens[cursor], '{')) continue;

    let depth = 1;
    let end = cursor + 1;
    let atCommandPosition = true;
    let skipRedirectionTarget = false;
    for (; end < tokens.length; end += 1) {
      const token = tokens[end];
      if (token.type === 'operator' && REDIRECTION_OPERATORS.has(token.operator)) {
        skipRedirectionTarget = true;
        continue;
      }
      if (token.type === 'word') {
        const text = staticWordText(token);
        if (skipRedirectionTarget) {
          skipRedirectionTarget = false;
        } else if (atCommandPosition && unquotedWord(token, '{')) {
          depth += 1;
          atCommandPosition = true;
        } else if (atCommandPosition && unquotedWord(token, '}')) {
          depth -= 1;
          atCommandPosition = false;
          if (depth === 0) break;
        } else if (atCommandPosition && ['then', 'do', 'else', 'elif', 'while', 'until', 'if', 'time', '!'].includes(text)) {
          atCommandPosition = true;
        } else {
          atCommandPosition = false;
        }
        if (depth > 0) marked.add(token);
        continue;
      }
      if (token.type === 'operator' && ['newline', ';', ';;', '&', '&&', '||', '|', '(', ')'].includes(token.operator)) {
        atCommandPosition = true;
      }
    }
    index = Math.max(index, end);
  }
  return marked;
}

function splitSimpleCommands(tokens) {
  const commands = [];
  let current = [];
  let pendingRedirection = null;
  let conditional = false;
  let pipeline = false;
  let continuationOperator = null;
  let frameOverflow = false;
  const frames = [];
  const functionBodyWords = collectFunctionBodyWords(tokens);

  function innermostGroup() {
    for (let index = frames.length - 1; index >= 0; index -= 1) {
      if (frames[index].type === 'G') return frames[index];
    }
    return null;
  }

  function uncertainFramePresent() {
    return frameOverflow || frames.some((frame) => (
      frame.type === 'S' || frame.type === 'C' || (frame.type === 'G' && frame.inherited === true)
    ));
  }

  function pushFrame(frame) {
    if (frames.length >= MAX_FRAME_STACK) {
      frameOverflow = true;
      return;
    }
    frames.push(frame);
  }

  function closeFrame(kind) {
    const top = frames[frames.length - 1];
    if (kind === 'group') {
      if (top?.type !== 'G') return null;
      frames.pop();
      return top;
    }
    const matching = kind === 'fi' ? ['if'] : kind === 'esac' ? ['case'] : ['while', 'until', 'for', 'select'];
    if (top?.type !== 'C' || !matching.includes(top.kind)) return null;
    frames.pop();
    return top;
  }

  function finish(options = {}) {
    if (current.some((item) => item.type !== 'redirection-operator')) {
      const words = current.filter((item) => item.type === 'word').map((item) => item.word);
      const classification = classifyCommand(words);
      const inFunctionBody = current.some((item) => item.word !== undefined && functionBodyWords.has(item.word));
      const uncertainContext =
        uncertainFramePresent() ||
        inFunctionBody ||
        conditional ||
        pipeline ||
        options.pipeline === true ||
        options.async === true;
      const opensControl = classification.frameOps.some((operation) => operation.op === 'open' && operation.kind !== 'group');
      current.classification = classification;
      current.executionCertain = !uncertainContext && !opensControl;
      current.groupFrame = innermostGroup();
      current.appliesGroupBuffers = [];
      commands.push(current);

      const openedGroups = [];
      for (const operation of classification.frameOps) {
        if (operation.op === 'open') {
          if (operation.kind === 'group') {
            const frame = { type: 'G', inherited: uncertainContext || opensControl, clears: new Set(), apply: false, parentGroup: innermostGroup() };
            pushFrame(frame);
            openedGroups.push(frame);
          } else {
            pushFrame({ type: 'C', kind: operation.kind });
          }
          continue;
        }
        const closed = closeFrame(operation.kind);
        if (closed !== null && closed.type === 'G') {
          closed.apply = frameOverflow !== true && !(options.pipeline === true || options.async === true);
          current.appliesGroupBuffers.push(closed);
        }
      }
      let openGroup;
      for (let index = openedGroups.length - 1; index >= 0; index -= 1) {
        if (frames.includes(openedGroups[index])) {
          openGroup = openedGroups[index];
          break;
        }
      }
      if (openGroup !== undefined) current.groupFrame = openGroup;
      if (frameOverflow) current.executionCertain = false;
    }
    current = [];
    pendingRedirection = null;
  }

  for (const token of tokens) {
    if (token.type === 'word') {
      continuationOperator = null;
      if (pendingRedirection !== null) {
        current.push({ type: 'redirection-target', operator: pendingRedirection, word: token });
        pendingRedirection = null;
      } else {
        current.push({ type: 'word', word: token });
      }
      continue;
    }
    if (REDIRECTION_OPERATORS.has(token.operator)) {
      current.push({ type: 'redirection-operator', token });
      pendingRedirection = token.operator;
      continue;
    }
    if (token.operator === '|') {
      finish({ pipeline: true });
      pipeline = true;
      continuationOperator = '|';
      continue;
    }
    if (token.operator === '&&' || token.operator === '||') {
      finish();
      conditional = true;
      pipeline = false;
      continuationOperator = token.operator;
      continue;
    }
    if (token.operator === 'newline' && continuationOperator !== null) {
      continue;
    }
    if (token.operator === '(') {
      finish();
      pushFrame({ type: 'S' });
      conditional = false;
      pipeline = false;
      continuationOperator = null;
      continue;
    }
    if (token.operator === ')') {
      finish();
      if (frames[frames.length - 1]?.type === 'S') frames.pop();
      conditional = false;
      pipeline = false;
      continuationOperator = null;
      continue;
    }
    if (token.operator === '&') {
      finish({ async: true });
      conditional = false;
      pipeline = false;
      continuationOperator = null;
      continue;
    }
    if (SEPARATOR_OPERATORS.has(token.operator)) {
      finish();
      conditional = false;
      pipeline = false;
      continuationOperator = null;
    }
  }
  finish();
  return commands;
}

function cloneTaintState(state) {
  const copy = new Map();
  for (const [name, value] of state.entries()) copy.set(name, { ...value });
  return copy;
}

function stateWithLiveAssignments(preCommandState, state) {
  const scanState = cloneTaintState(preCommandState);
  for (const [name, provenance] of state.entries()) scanState.set(name, { ...provenance });
  return scanState;
}

function firstTaintedUseInAssignment(word, state, context) {
  let incomplete = false;

  function scanParts(parts, depth) {
    for (const part of parts) {
      if (!chargeAnalysisWork(context, 1)) {
        incomplete = true;
        return null;
      }
      if (part.kind === 'var' && state.has(part.name)) {
        return { part, provenance: state.get(part.name) };
      }
      if (part.kind === 'substitution' && depth < 8) {
        const nested = scanTokens(part.tokens, depth + 1);
        if (nested !== null || incomplete) return nested;
      }
    }
    return null;
  }

  function scanTokens(tokens, depth) {
    for (const token of tokens) {
      if (token.type !== 'word') continue;
      const nested = scanParts(token.parts, depth);
      if (nested !== null || incomplete) return nested;
    }
    return null;
  }

  return { use: scanParts(word.parts, 0), incomplete };
}

function propagateAssignment(word, state, scanState, canClear, context, clearName, noteTaintAddition = null) {
  const assignment = assignmentInfo(word);
  if (assignment === null) return false;
  const scan = firstTaintedUseInAssignment(word, scanState, context);
  if (scan.use === null) {
    const hasSubstitution = word.parts.some((part) => part.kind === 'substitution');
    if (canClear && scan.incomplete !== true && !hasSubstitution) clearName(assignment.name);
    return true;
  }
  state.set(assignment.name, {
    sourceEnv: scan.use.provenance.sourceEnv,
    original: false,
    copyName: assignment.name,
    copyStart: word.start,
    copyEnd: word.end,
  });
  if (noteTaintAddition !== null) noteTaintAddition(assignment.name);
  return true;
}

function addEvent(events, part, provenance, kind, consumer = null) {
  events.push({
    sourceEnv: provenance.sourceEnv,
    variableName: part.name,
    kind,
    start: part.start,
    end: part.end,
    copied: provenance.original !== true,
    copyName: provenance.copyName ?? null,
    copyStart: provenance.copyStart ?? null,
    copyEnd: provenance.copyEnd ?? null,
    consumer,
  });
}

function commandBaseName(value) {
  return value === null ? '' : value.replace(/\\/g, '/').split('/').pop().toLowerCase();
}

function unquotedStaticWordText(word) {
  if (word === undefined || word === null || word.hadQuote === true || word.hadEscape === true) return null;
  return staticWordText(word);
}

function ambiguousOptionContinuations(index) {
  return [
    { index: index + 1, certain: false },
    { index: index + 2, certain: false },
  ];
}

function envOperandContinuations(words, index) {
  let cursor = index + 1;
  let optionsDone = false;
  while (cursor < words.length) {
    const word = words[cursor];
    if (assignmentInfo(word) !== null) {
      cursor += 1;
      continue;
    }
    const text = staticWordText(word);
    if (text === null) return [{ index: cursor, certain: true }];
    if (!optionsDone && text === '--') {
      optionsDone = true;
      cursor += 1;
      continue;
    }
    if (optionsDone) return [{ index: cursor, certain: true }];
    if (text === '-i' || text === '-0' || text === '--ignore-environment' || text === '--null') {
      cursor += 1;
      continue;
    }
    if (text === '-u' || text === '-C' || text === '-S' || text === '--unset' || text === '--chdir' || text === '--split-string') {
      cursor += 2;
      continue;
    }
    if (text.startsWith('--unset=') || text.startsWith('--chdir=')) {
      cursor += 1;
      continue;
    }
    if (text.startsWith('-')) return ambiguousOptionContinuations(cursor);
    return [{ index: cursor, certain: true }];
  }
  return [{ index: cursor, certain: true }];
}

function niceOperandContinuations(words, index) {
  const cursor = index + 1;
  const text = words[cursor] === undefined ? null : staticWordText(words[cursor]);
  if (text === '-n' || text === '--adjustment') return [{ index: cursor + 2, certain: true }];
  if (text !== null && (text.startsWith('-n') || text.startsWith('--adjustment='))) return [{ index: cursor + 1, certain: true }];
  if (text !== null && text.startsWith('-')) return ambiguousOptionContinuations(cursor);
  return [{ index: cursor, certain: true }];
}

function sudoOperandContinuations(words, index) {
  let cursor = index + 1;
  while (cursor < words.length) {
    const text = staticWordText(words[cursor]);
    if (text === null) return [{ index: cursor, certain: true }];
    if (text === '--') return [{ index: cursor + 1, certain: true }];
    if (!text.startsWith('-')) return [{ index: cursor, certain: true }];
    if (['-u', '-g', '-h', '-p', '-C', '-T', '-R', '-U'].includes(text)) {
      cursor += 2;
      continue;
    }
    return ambiguousOptionContinuations(cursor);
  }
  return [{ index: cursor, certain: true }];
}

function commandOperandContinuations(words, index) {
  let cursor = index + 1;
  while (cursor < words.length) {
    const text = staticWordText(words[cursor]);
    if (text === '-p' || text === '--') {
      cursor += 1;
      continue;
    }
    if (text === '-v' || text === '-V') return [{ index: words.length, certain: true }];
    if (text !== null && text.startsWith('-')) return ambiguousOptionContinuations(cursor);
    return [{ index: cursor, certain: true }];
  }
  return [{ index: cursor, certain: true }];
}

function wrapperContinuations(words, index, baseName) {
  if (baseName === 'env') return envOperandContinuations(words, index);
  if (baseName === 'nice') return niceOperandContinuations(words, index);
  if (baseName === 'sudo') return sudoOperandContinuations(words, index);
  return commandOperandContinuations(words, index);
}

function classifyCommand(words) {
  const frameOps = [];
  let cursor = 0;
  let structuralCommand = false;
  let timeOptionIndex = -1;

  for (;;) {
    if (cursor >= words.length) break;
    const text = unquotedStaticWordText(words[cursor]);
    if (text === null) break;
    if (text === 'then' || text === 'do' || text === 'else' || text === 'elif' || text === '!') {
      cursor += 1;
      continue;
    }
    if (text === '{') {
      frameOps.push({ op: 'open', kind: 'group' });
      cursor += 1;
      continue;
    }
    if (text === '}') {
      frameOps.push({ op: 'close', kind: 'group' });
      cursor += 1;
      continue;
    }
    if (text === 'if' || text === 'while' || text === 'until') {
      frameOps.push({ op: 'open', kind: text });
      cursor += 1;
      continue;
    }
    if (text === 'for' || text === 'select' || text === 'case') {
      frameOps.push({ op: 'open', kind: text });
      cursor += 1;
      structuralCommand = true;
      break;
    }
    if (text === 'fi' || text === 'done' || text === 'esac') {
      frameOps.push({ op: 'close', kind: text });
      cursor += 1;
      continue;
    }
    if (text === 'time') {
      cursor += 1;
      const nextText = cursor < words.length ? unquotedStaticWordText(words[cursor]) : null;
      if (nextText === '-p') cursor += 1;
      else if (nextText !== null && nextText.startsWith('-')) timeOptionIndex = cursor;
      continue;
    }
    break;
  }

  const prefixEnd = cursor;
  if (structuralCommand) {
    return {
      prefixEnd,
      assignmentOnly: false,
      candidates: [],
      identityCertain: true,
      frameOps,
      compoundOwner: compoundHeredocOwner(words),
      candidateCapHit: false,
    };
  }

  while (cursor < words.length && assignmentInfo(words[cursor]) !== null) cursor += 1;
  if (cursor >= words.length) {
    return {
      prefixEnd,
      assignmentOnly: true,
      candidates: [],
      identityCertain: true,
      frameOps,
      compoundOwner: compoundHeredocOwner(words),
      candidateCapHit: false,
    };
  }

  const queue = [{ index: cursor, certain: timeOptionIndex === -1, depth: 0 }];
  if (timeOptionIndex !== -1 && timeOptionIndex === cursor) queue.push({ index: cursor + 1, certain: false, depth: 0 });
  const candidates = [];
  const seenCandidates = new Set();
  const seenContinuations = new Set();
  let certain = timeOptionIndex === -1;
  let candidateCapHit = false;
  let exploredStates = 0;

  while (queue.length > 0) {
    const state = queue.shift();
    exploredStates += 1;
    if (exploredStates > MAX_COMMAND_CANDIDATES * 4) {
      candidateCapHit = true;
      break;
    }
    let index = state.index;
    while (index < words.length && assignmentInfo(words[index]) !== null) index += 1;
    if (index >= words.length) continue;
    if (seenContinuations.has(index)) continue;
    seenContinuations.add(index);

    const word = words[index];
    const commandName = staticWordText(word);
    const baseName = commandBaseName(commandName);
    if (commandName !== null && WRAPPER_COMMANDS.has(baseName)) {
      if (state.depth >= 8) candidateCapHit = true;
      else {
        for (const continuation of wrapperContinuations(words, index, baseName)) {
          queue.push({ index: continuation.index, certain: state.certain && continuation.certain, depth: state.depth + 1 });
        }
        continue;
      }
    }

    const key = `${index}|${commandName ?? ''}`;
    if (!seenCandidates.has(key)) {
      if (candidates.length >= MAX_COMMAND_CANDIDATES) {
        candidateCapHit = true;
        break;
      }
      seenCandidates.add(key);
      candidates.push({ effectiveIndex: index, commandName, baseName });
    }
    if (state.certain !== true || commandName === null) certain = false;
  }
  if (queue.length > 0) candidateCapHit = true;

  if (candidateCapHit) {
    for (let index = cursor; index < words.length; index += 1) {
      const commandName = staticWordText(words[index]);
      const baseName = commandBaseName(commandName);
      if (commandName === null) continue;
      if (!POSIX_SHELLS.has(baseName) && commandName !== 'eval' && commandName !== 'source' && commandName !== '.') continue;
      const key = `${index}|${commandName}`;
      if (seenCandidates.has(key)) continue;
      seenCandidates.add(key);
      candidates.push({ effectiveIndex: index, commandName, baseName });
    }
  }

  return {
    prefixEnd,
    assignmentOnly: false,
    candidates,
    identityCertain: candidateCapHit !== true && certain === true && candidates.length <= 1,
    frameOps,
    compoundOwner: compoundHeredocOwner(words),
    candidateCapHit,
  };
}

function commandResolution(words, classification) {
  let commandIndex = -1;
  for (let index = 0; index < words.length; index += 1) {
    if (assignmentInfo(words[index]) !== null) continue;
    commandIndex = index;
    break;
  }
  const candidate = classification.candidates[0] ?? null;
  const effectiveIndex = candidate === null ? -1 : candidate.effectiveIndex;
  const commandWord = effectiveIndex === -1 ? null : words[effectiveIndex];
  const commandText = candidate === null ? null : candidate.commandName;
  return {
    commandIndex,
    effectiveIndex,
    commandWord,
    commandName: commandText,
    baseName: commandBaseName(commandText),
    classification,
  };
}

function resolveCommand(words) {
  return commandResolution(words, classifyCommand(words));
}

function shellCodeOperand(words, commandIndex) {
  for (let index = commandIndex + 1; index < words.length; index += 1) {
    const text = staticWordText(words[index]);
    if (text === null) continue;
    if (text === '--') return -1;
    if (text === '-o' || text === '--option') {
      index += 1;
      continue;
    }
    if (/^-[A-Za-z]*c(?:[A-Za-z]*)?$/.test(text)) return index + 1;
    if (text.startsWith('-')) continue;
    return -1;
  }
  return -1;
}

function analyzeNestedShellCode(word, state, events, context) {
  if (context.depth >= 8) {
    context.diagnostics.push({ code: 'shell-parser-depth-limit', message: 'shell parser recursion limit reached; nested shell code was not analyzed' });
    return;
  }
  const code = staticWordText(word);
  if (code === null || code.trim() === '') return;
  const firstPart = word.parts.find((part) => part.kind === 'literal');
  const baseOffset = firstPart === undefined ? word.start : firstPart.start;
  analyzeShellText(code, cloneTaintState(state), events, {
    baseOffset,
    depth: context.depth + 1,
    diagnostics: context.diagnostics,
    budget: context.budget,
    heredocBudget: context.heredocBudget,
    lexBudget: context.lexBudget,
    analysisBudget: context.analysisBudget,
    taintClearingEnabled: context.taintClearingEnabled,
  });
}

function scanOneHeredoc(script, heredoc, state, events, context) {
  if (!heredoc.expands || !heredoc.shellFed) return;
  let index = heredoc.bodyStart;
  while (index < heredoc.contentEnd) {
    if (!spendBudget(context.budget)) {
      noteWorkLimit(context.diagnostics, context.budget);
      break;
    }
    const char = script[index];
    if (char === '\\') {
      if (index + 1 < heredoc.contentEnd && !spendBudget(context.budget)) {
        noteWorkLimit(context.diagnostics, context.budget);
        break;
      }
      index += 2;
      continue;
    }
    if (char === '$') {
      const capture = scanHeredocVariable(script, index, context.budget);
      if (capture !== null) {
        const provenance = state.get(capture.name);
        if (provenance !== undefined) {
          addEvent(
            events,
            { name: capture.name, start: index + heredoc.baseOffset, end: capture.endIndex + heredoc.baseOffset },
            provenance,
            'shell-fed-heredoc',
            'shell',
          );
        }
        index = capture.endIndex;
        continue;
      }
      if (context.budget !== null && context.budget !== undefined && context.budget.remaining === 0) {
        noteWorkLimit(context.diagnostics, context.budget);
        break;
      }
    }
    index += 1;
  }
}

function clearTaintForCommand(command, state, name) {
  const frame = command.groupFrame ?? null;
  if (frame !== null) {
    frame.clears.add(name);
    return;
  }
  state.delete(name);
}

function applyGroupBuffers(command, state) {
  for (const frame of command.appliesGroupBuffers ?? []) {
    if (frame.apply !== true) continue;
    if (frame.parentGroup !== null && frame.parentGroup !== undefined) {
      for (const name of frame.clears) frame.parentGroup.clears.add(name);
      continue;
    }
    for (const name of frame.clears) state.delete(name);
  }
}

function unsetVariableNames(words, commandIndex) {
  const names = [];
  let options = true;
  for (let index = commandIndex + 1; index < words.length; index += 1) {
    const text = staticWordText(words[index]);
    if (options && text === '--') {
      options = false;
      continue;
    }
    if (options && text !== null && text.startsWith('-')) {
      if (text === '-v') continue;
      return [];
    }
    options = false;
    if (text !== null && /^[A-Za-z_][A-Za-z0-9_]*$/.test(text)) names.push(text);
  }
  return names;
}

function noteTaintAdditionForCommand(command, name) {
  for (let frame = command.groupFrame ?? null; frame !== null && frame !== undefined; frame = frame.parentGroup ?? null) {
    frame.clears.delete(name);
  }
}

function analyzeTokens(tokens, state, events, context) {
  const commands = splitSimpleCommands(tokens);

  for (const command of commands) {
    if (!chargeAnalysisWork(context, Math.max(1, command.length))) return;
    const words = command.filter((item) => item.type === 'word').map((item) => item.word);
    const wordIndexes = new Map(words.map((word, index) => [word, index]));
    const classification = command.classification ?? classifyCommand(words);
    const resolved = commandResolution(words, classification);
    const canClearTaint = context.taintClearingEnabled !== false && command.executionCertain !== false && classification.identityCertain === true;
    const preCommandState = cloneTaintState(state);
    const candidates = classification.candidates;
    const commandWordIndexes = new Set(candidates.map((candidate) => candidate.effectiveIndex));
    const operandConsumers = new Map();
    for (const candidate of candidates) {
      if (candidate.commandName === null || !POSIX_SHELLS.has(candidate.baseName)) continue;
      const operand = shellCodeOperand(words, candidate.effectiveIndex);
      if (operand !== -1 && !operandConsumers.has(operand)) operandConsumers.set(operand, candidate.commandName);
    }
    const clearName = (name) => clearTaintForCommand(command, state, name);

    for (const item of command) {
      if (item.type === 'redirection-operator') continue;
      const word = item.word;
      const wordIndex = item.type === 'word' ? wordIndexes.get(word) ?? -1 : -1;

      if (item.type === 'redirection-target') {
        for (const part of word.parts) {
          if (part.kind === 'substitution') {
            analyzeTokens(part.tokens, stateWithLiveAssignments(preCommandState, state), events, { ...context, depth: context.depth + 1 });
            continue;
          }
          if (part.kind !== 'var' || item.operator === '<<' || item.operator === '<<-') continue;
          const provenance = preCommandState.get(part.name);
          if (provenance !== undefined) addEvent(events, part, provenance, 'redirection-target', item.operator);
        }
        continue;
      }

      for (const part of word.parts) {
        if (part.kind === 'substitution') {
          analyzeTokens(part.tokens, stateWithLiveAssignments(preCommandState, state), events, { ...context, depth: context.depth + 1 });
        }
      }

      const assignment = assignmentInfo(word);
      const assignmentOnlyCommand = classification.assignmentOnly === true && assignment !== null;
      const builtinAssignment = assignment !== null && candidates.some((candidate) => (
        candidate.commandName !== null && ASSIGNMENT_BUILTINS.has(candidate.commandName) && wordIndex > candidate.effectiveIndex
      ));
      const firstCandidateIndex = candidates.length === 0 ? -1 : Math.min(...candidates.map((candidate) => candidate.effectiveIndex));
      const assignmentContext = assignment !== null && (
        assignmentOnlyCommand || builtinAssignment || (firstCandidateIndex !== -1 && wordIndex < firstCandidateIndex)
      );

      if (assignmentContext && (assignmentOnlyCommand || builtinAssignment)) {
        const assignmentScanState = stateWithLiveAssignments(preCommandState, state);
        propagateAssignment(
          word,
          state,
          assignmentScanState,
          canClearTaint,
          context,
          clearName,
          (name) => noteTaintAdditionForCommand(command, name),
        );
      }

      for (const part of word.parts) {
        if (part.kind !== 'var') continue;
        const provenance = preCommandState.get(part.name);
        if (provenance === undefined || assignmentContext) continue;
        const dangerousEval = candidates.find((candidate) => (
          wordIndex > candidate.effectiveIndex &&
          (candidate.commandName === 'eval' || candidate.commandName === 'source' || candidate.commandName === '.')
        ));
        const shellConsumer = operandConsumers.get(wordIndex);
        if (dangerousEval !== undefined || shellConsumer !== undefined) {
          addEvent(events, part, provenance, 'dangerous-consumer', dangerousEval?.commandName ?? shellConsumer);
        } else if (commandWordIndexes.has(wordIndex)) {
          addEvent(events, part, provenance, 'command-word');
        } else if (part.quoted === 'unquoted') {
          addEvent(events, part, provenance, 'unquoted');
        }
      }

      if (operandConsumers.has(wordIndex)) analyzeNestedShellCode(word, preCommandState, events, context);
    }

    if (resolved.commandName === 'unset' && canClearTaint) {
      for (const name of unsetVariableNames(words, resolved.effectiveIndex)) clearName(name);
    }

    applyGroupBuffers(command, state);

    for (const item of command) {
      if (item.type !== 'redirection-operator' || (item.token.operator !== '<<' && item.token.operator !== '<<-')) continue;
      const heredoc = context.heredocsByOperator.get(item.token.start);
      if (heredoc !== undefined && !context.scannedHeredocs.has(heredoc.operatorStart)) {
        context.scannedHeredocs.add(heredoc.operatorStart);
        scanOneHeredoc(context.script, heredoc, state, events, context);
      }
    }
  }
}

function scanHeredocVariable(text, dollarIndex, budget = null) {
  if (text.startsWith('${', dollarIndex)) {
    const capture = captureBracedVariable(text, dollarIndex, budget);
    return capture;
  }
  return captureSimpleVariable(text, dollarIndex, budget);
}

function analyzeShellText(text, initialState, events, options) {
  const baseOffset = options.baseOffset ?? 0;
  const depth = options.depth ?? 0;
  const diagnostics = options.diagnostics ?? [];
  const heredocBudget = options.heredocBudget ?? { remaining: 50000 };
  const lexBudget = options.lexBudget ?? { remaining: 50000 };
  const analysisBudget = options.analysisBudget ?? options.budget ?? { remaining: 50000 };
  const heredocs = extractHeredocs(text, heredocBudget, diagnostics).map((heredoc) => ({
    ...heredoc,
    baseOffset,
    operatorStart: heredoc.operatorStart + baseOffset,
  }));
  const masked = maskHeredocBodies(text, heredocs);
  const tokens = lexShell(masked, baseOffset, depth, diagnostics, lexBudget);
  analyzeTokens(tokens, initialState, events, {
    depth,
    diagnostics,
    budget: analysisBudget,
    heredocBudget,
    lexBudget,
    analysisBudget,
    taintClearingEnabled: options.taintClearingEnabled !== false && heredocBudget.truncated !== true,
    heredocs,
    heredocsByOperator: new Map(heredocs.map((entry) => [entry.operatorStart, entry])),
    scannedHeredocs: new Set(),
    script: text,
  });
  return { tokens, heredocs, diagnostics };
}

/**
 * Analyze one POSIX-like run script for uses of initially tainted names.
 *
 * @param {string} script Shell source, already decoded out of workflow YAML.
 * @param {Array<object>} initialTaint Entries with name and sourceEnv.
 * @returns {{events: object[], tokens: object[], heredocs: object[], diagnostics: object[]}}
 */
export function analyzeShellTaint(script, initialTaint) {
  const text = String(script);
  const state = new Map();
  for (const entry of initialTaint) {
    if (entry === null || typeof entry !== 'object') continue;
    if (typeof entry.name !== 'string' || typeof entry.sourceEnv !== 'string') continue;
    state.set(entry.name, {
      sourceEnv: entry.sourceEnv,
      original: true,
    });
  }
  const events = [];
  const diagnostics = [];
  const analyzed = analyzeShellText(text, state, events, { baseOffset: 0, depth: 0, diagnostics });
  events.sort((left, right) => left.start - right.start || left.end - right.end || compareText(left.sourceEnv, right.sourceEnv));
  return { events, tokens: analyzed.tokens, heredocs: analyzed.heredocs, diagnostics };
}

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

export const internals = Object.freeze({
  pipelineFeedsPosixShell,
});

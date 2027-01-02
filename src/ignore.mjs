/**
 * Inline suppression comments.
 *
 * Supported forms, in any text file:
 *
 *   // sentinel-ignore-next-line
 *   // sentinel-ignore-next-line actions/write-all-permissions, mcp/secret-in-env
 *   const value = eval(input); // sentinel-ignore-line repo/dangerous-eval
 *   // sentinel-ignore-file -- generated fixture
 *
 * A marker with nothing behind it suppresses every rule for its target. With
 * text that holds no rule id, such as a mistyped one, it suppresses nothing.
 * Everything after "--" is treated as a human reason and ignored.
 */

import { maskJsSource, maskPythonSource } from './rules/repo.mjs';

const MARKER_PATTERN = /sentinel-ignore-(next-line|line|file)\b([^\r\n]*?)(?=sentinel-ignore-|[\r\n]|$)/g;


const JS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx']);
const PYTHON_EXTENSIONS = new Set(['.py', '.pyi']);

function sourceKind(options) {
  if (options === null || typeof options !== 'object') return null;
  const name = String(options.path ?? options.name ?? '');
  const dot = name.lastIndexOf('.');
  const extension = dot === -1 ? '' : name.slice(dot).toLowerCase();
  if (JS_EXTENSIONS.has(extension)) return 'javascript';
  if (PYTHON_EXTENSIONS.has(extension)) return 'python';
  const kinds = new Set([...(options.fileTypes ?? []), ...(options.mappedFileTypes ?? [])]);
  return kinds.has('python') ? 'python' : null;
}

/** A letter, a mark on one or a digit of any script, an underscore or a dollar sign. An empty text is none. */
function isJsWordCharacter(character) {
  return /[\p{L}\p{M}\p{N}_$]/u.test(character);
}

function ordinaryStringRanges(text, options) {
  const kind = sourceKind(options);
  const ranges = [];
  if (kind === 'javascript') {
    maskJsSource(text, { strings: true, stringRanges: ranges });
    return ranges.filter(([start, end]) => {
      // The range leaves out both quotes. A quote beside a JavaScript word is more
      // likely to be an apostrophe or a measurement in text than the end of a string.
      return !isJsWordCharacter(text.charAt(start - 2)) && !isJsWordCharacter(text.charAt(end + 1));
    });
  }
  if (kind === 'python') maskPythonSource(text, { stringRanges: ranges });
  return ranges;
}

function insideRanges(ranges, offset) {
  let low = 0;
  let high = ranges.length - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    const [start, end] = ranges[middle];
    if (offset < start) high = middle - 1;
    else if (offset >= end) low = middle + 1;
    else return true;
  }
  return false;
}

function isLowerAscii(code) {
  return code >= 97 && code <= 122;
}

function isRuleIdCharacter(code) {
  return isLowerAscii(code) || (code >= 48 && code <= 57) || code === 45;
}

function addSuppression(store, ruleIds) {
  if (ruleIds.length === 0) {
    store.all = true;
    return;
  }
  for (const ruleId of ruleIds) store.rules.add(ruleId);
}

// The start of the reason, or the end of the comment that the marker stands in.
const MARKER_END = /--|\*\/|#\}/;

/** The rule ids behind a marker, or null when the text there names none. */
function ruleIdsFrom(rest) {
  const text = rest.split(MARKER_END, 1)[0];
  const ruleIds = [];
  let index = 0;
  while (index < text.length) {
    while (index < text.length && !isLowerAscii(text.charCodeAt(index))) index += 1;
    if (index >= text.length) break;

    const start = index;
    let cursor = index + 1;
    while (cursor < text.length && isRuleIdCharacter(text.charCodeAt(cursor))) cursor += 1;
    if (text[cursor] !== '/') {
      index = cursor;
      continue;
    }

    const afterSlash = cursor + 1;
    if (afterSlash >= text.length || !isLowerAscii(text.charCodeAt(afterSlash))) {
      index = afterSlash;
      continue;
    }

    let end = afterSlash + 1;
    while (end < text.length && isRuleIdCharacter(text.charCodeAt(end))) end += 1;
    ruleIds.push(text.slice(start, end));
    index = end;
  }
  // A quote right behind the marker ends the string it stands in, so other text there is not about it.
  return ruleIds.length === 0 && !/^["'`]/.test(text) && /[\p{L}\p{N}]/u.test(text) ? null : ruleIds;
}

/**
 * Build a suppression index for one file.
 *
 * @param {string} text
 * @returns {{
 *   fileAll: boolean,
 *   fileRules: Set<string>,
 *   lineMap: Map<number, {all: boolean, rules: Set<string>}>,
 *   unreadLines: number[],
 *   stringLines: number[],
 *   isFileIgnored(ruleId?: string): boolean,
 *   isSuppressed(line: number, ruleId: string): boolean
 * }}
 */
export function buildIgnoreMap(text, options = {}) {
  const source = String(text);
  const stringRanges = ordinaryStringRanges(source, options);
  const lines = source.split('\n');
  const fileRules = new Set();
  const lineMap = new Map();
  const unreadLines = [];
  const stringLines = [];
  let fileAll = false;

  let lineStart = 0;
  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    MARKER_PATTERN.lastIndex = 0;
    let match;
    while ((match = MARKER_PATTERN.exec(lines[index])) !== null) {
      if (insideRanges(stringRanges, lineStart + match.index)) {
        if (stringLines.at(-1) !== lineNumber) stringLines.push(lineNumber);
        continue;
      }
      const kind = match[1];
      const ruleIds = ruleIdsFrom(match[2] ?? '');
      if (ruleIds === null) {
        unreadLines.push(lineNumber);
        continue;
      }

      if (kind === 'file') {
        if (ruleIds.length === 0) fileAll = true;
        for (const ruleId of ruleIds) fileRules.add(ruleId);
        continue;
      }

      const targetLine = kind === 'next-line' ? lineNumber + 1 : lineNumber;
      let store = lineMap.get(targetLine);
      if (store === undefined) {
        store = { all: false, rules: new Set() };
        lineMap.set(targetLine, store);
      }
      addSuppression(store, ruleIds);
    }
    lineStart += lines[index].length + 1;
  }

  function isFileIgnored(ruleId) {
    if (fileAll) return true;
    return typeof ruleId === 'string' && fileRules.has(ruleId);
  }

  function isSuppressed(line, ruleId) {
    if (fileAll || fileRules.has(ruleId)) return true;
    const store = lineMap.get(line);
    if (store === undefined) return false;
    return store.all || store.rules.has(ruleId);
  }

  return { fileAll, fileRules, lineMap, unreadLines, stringLines, isFileIgnored, isSuppressed };
}

/**
 * True when text contains any suppression marker. Cheap pre-check.
 * @param {string} text
 */
export function hasIgnoreMarkers(text) {
  MARKER_PATTERN.lastIndex = 0;
  return MARKER_PATTERN.test(String(text));
}

/**
 * Tiny dependency-free glob matcher.
 *
 * Supported syntax:
 *   **        any characters, including slashes
 *   two stars followed by a slash: zero or more leading directories
 *   *         any characters except a slash
 *   ?         exactly one character except a slash
 *   {a,b}     alternation
 *   [abc]     character class
 *
 * A pattern without a slash matches at any depth, exactly like minimatch.
 * All paths are normalized to forward slashes before matching.
 */

const cache = new Map();

const EPSILON = -1;
const LITERAL = 0;
const NOT_SLASH = 1;
const DOT = 2;
const CHARACTER_CLASS = 3;

function escapeRegExpChar(char) {
  return char.replace(/[.+^${}()|[\]\\]/g, '\\$&');
}

function splitBraceAlternatives(text) {
  const parts = [];
  let start = 0;
  let inClass = false;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (char === '[' && !inClass) inClass = true;
    else if (char === ']' && inClass) inClass = false;
    else if (char === ',' && !inClass) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

function compileGlobBody(source, pattern) {
  let out = '';
  let index = 0;

  while (index < source.length) {
    const char = source[index];

    if (char === '*') {
      if (source[index + 1] === '*') {
        if (source[index + 2] === '/') {
          out += '(?:[^/]+/)*';
          // More of them in a row mean the same and would make the expression very slow.
          while (source.startsWith('**/', index)) index += 3;
        } else {
          out += '.*';
          index += 2;
        }
      } else {
        out += '[^/]*';
        index += 1;
      }
      continue;
    }

    if (char === '?') {
      out += '[^/]';
      index += 1;
      continue;
    }

    if (char === '{') {
      const end = source.indexOf('}', index + 1);
      if (end === -1) throw new SyntaxError(`unbalanced "{" in glob pattern: ${pattern}`);
      const alternatives = splitBraceAlternatives(source.slice(index + 1, end)).map((part) =>
        compileGlobBody(part, pattern)
      );
      out += '(?:' + alternatives.join('|') + ')';
      index = end + 1;
      continue;
    }

    if (char === '[') {
      const end = source.indexOf(']', index + 1);
      if (end === -1) throw new SyntaxError(`unbalanced "[" in glob pattern: ${pattern}`);
      let body = source.slice(index + 1, end).replace(/\\/g, '\\\\');
      if (body.startsWith('!')) body = '^' + body.slice(1);
      out += '[' + body + ']';
      index = end + 1;
      continue;
    }

    out += escapeRegExpChar(char);
    index += 1;
  }

  return out;
}

function normalizedPatternSource(pattern) {
  let source = pattern.replace(/\\/g, '/');
  if (source.startsWith('./')) source = source.slice(2);
  if (source.startsWith('/')) source = source.slice(1);
  if (!source.includes('/')) source = '**/' + source;
  return source;
}

/**
 * Convert a glob pattern into an anchored RegExp.
 * @param {string} pattern
 * @returns {RegExp}
 */
export function globToRegExp(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0) {
    throw new TypeError('glob pattern must be a non-empty string');
  }

  return new RegExp('^' + compileGlobBody(normalizedPatternSource(pattern), pattern) + '$');
}

function epsilon(states, accept = false) {
  const state = { kind: EPSILON, value: null, out: [], accept, index: states.length };
  states.push(state);
  return state;
}

function consuming(states, kind, value) {
  const state = { kind, value: kind === LITERAL ? value.charCodeAt(0) : value, out: [], accept: false, index: states.length };
  states.push(state);
  return state;
}

function emptyFragment(states) {
  const state = epsilon(states);
  return { start: state, dangling: [state] };
}

function single(states, kind, value) {
  const state = consuming(states, kind, value);
  return { start: state, dangling: [state] };
}

function join(first, second) {
  for (const state of first.dangling) state.out.push(second.start);
  return { start: first.start, dangling: second.dangling };
}

function choice(states, alternatives) {
  const start = epsilon(states);
  const end = epsilon(states);
  for (const alternative of alternatives) {
    start.out.push(alternative.start);
    for (const state of alternative.dangling) state.out.push(end);
  }
  return { start, dangling: [end] };
}

function zeroOrMore(states, fragment) {
  const start = epsilon(states);
  const end = epsilon(states);
  start.out.push(fragment.start, end);
  for (const state of fragment.dangling) state.out.push(start);
  return { start, dangling: [end] };
}

function oneOrMore(states, fragment) {
  const split = epsilon(states);
  const end = epsilon(states);
  for (const state of fragment.dangling) state.out.push(split);
  split.out.push(fragment.start, end);
  return { start: fragment.start, dangling: [end] };
}

function directoryStars(states) {
  const part = join(
    oneOrMore(states, single(states, NOT_SLASH)),
    single(states, LITERAL, '/')
  );
  return zeroOrMore(states, part);
}

function characterClass(source, index, end) {
  let body = source.slice(index + 1, end).replace(/\\/g, '\\\\');
  if (body.startsWith('!')) body = '^' + body.slice(1);
  return new RegExp('[' + body + ']');
}

function compileGlobFragment(source, pattern, states) {
  let fragment = null;
  let index = 0;
  const append = (part) => {
    fragment = fragment === null ? part : join(fragment, part);
  };

  while (index < source.length) {
    const char = source[index];

    if (char === '*') {
      if (source[index + 1] === '*') {
        if (source[index + 2] === '/') {
          append(directoryStars(states));
          while (source.startsWith('**/', index)) index += 3;
        } else {
          append(zeroOrMore(states, single(states, DOT)));
          index += 2;
        }
      } else {
        append(zeroOrMore(states, single(states, NOT_SLASH)));
        index += 1;
      }
      continue;
    }

    if (char === '?') {
      append(single(states, NOT_SLASH));
      index += 1;
      continue;
    }

    if (char === '{') {
      const end = source.indexOf('}', index + 1);
      if (end === -1) throw new SyntaxError(`unbalanced "{" in glob pattern: ${pattern}`);
      const alternatives = splitBraceAlternatives(source.slice(index + 1, end)).map((part) =>
        compileGlobFragment(part, pattern, states)
      );
      append(choice(states, alternatives));
      index = end + 1;
      continue;
    }

    if (char === '[') {
      const end = source.indexOf(']', index + 1);
      if (end === -1) throw new SyntaxError(`unbalanced "[" in glob pattern: ${pattern}`);
      append(single(states, CHARACTER_CLASS, characterClass(source, index, end)));
      index = end + 1;
      continue;
    }

    append(single(states, LITERAL, char));
    index += 1;
  }

  return fragment ?? emptyFragment(states);
}

function orBits(target, source, firstWord = 0, lastWord = source.length - 1) {
  for (let index = firstWord; index <= lastWord; index += 1) target[index] |= source[index];
}

function stateMatches(state, text, index, code) {
  switch (state.kind) {
    case LITERAL:
      return code === state.value;
    case NOT_SLASH:
      return code !== 47;
    case DOT:
      return code !== 10 && code !== 13 && code !== 0x2028 && code !== 0x2029;
    case CHARACTER_CLASS:
      return state.value.test(text[index]);
    default:
      return false;
  }
}

/**
 * Compile a glob to a small automaton. Regular expressions decide the same
 * language here, but JavaScript evaluates them by backtracking. The automaton
 * carries every active branch at once, so a near miss costs path length times
 * pattern size, never an exponential walk through the stars.
 */
function compileGlobMatcher(source, pattern) {
  const states = [];
  const fragment = compileGlobFragment(source, pattern, states);
  const accept = epsilon(states, true);
  for (const state of fragment.dangling) state.out.push(accept);

  const wordCount = Math.ceil(states.length / 32);
  const empty = () => new Uint32Array(wordCount);
  const closures = new Array(states.length);

  function closure(index) {
    const known = closures[index];
    if (known !== undefined) return known;
    const state = states[index];
    const bits = empty();
    if (state.kind !== EPSILON) {
      bits[index >> 5] |= 1 << (index & 31);
    } else {
      if (state.accept) bits[index >> 5] |= 1 << (index & 31);
      for (const next of state.out) orBits(bits, closure(next.index));
    }
    closures[index] = bits;
    return bits;
  }

  const advance = states.map((state) => {
    const bits = empty();
    if (state.kind === EPSILON) return bits;
    for (const next of state.out) orBits(bits, closure(next.index));
    return bits;
  });
  const first = closure(fragment.start.index);
  const acceptBit = 1 << (accept.index & 31);
  const acceptWord = accept.index >> 5;
  const advanceBounds = advance.map((bits) => {
    let firstWord = 0;
    while (firstWord < wordCount && bits[firstWord] === 0) firstWord += 1;
    if (firstWord === wordCount) return null;
    let lastWord = wordCount - 1;
    while (bits[lastWord] === 0) lastWord -= 1;
    return [firstWord, lastWord];
  });

  if (states.length <= 32) {
    const firstBits = first[0] | 0;
    const advanceBits = advance.map((bits) => bits[0] | 0);
    return (text) => {
      let active = firstBits;
      for (let index = 0; index < text.length; index += 1) {
        const code = text.charCodeAt(index);
        let bits = active;
        let next = 0;
        while (bits !== 0) {
          const lowest = bits & -bits;
          const stateIndex = 31 - Math.clz32(lowest);
          if (stateMatches(states[stateIndex], text, index, code)) next |= advanceBits[stateIndex];
          bits &= bits - 1;
        }
        active = next;
      }
      return (active & acceptBit) !== 0;
    };
  }

  return (text) => {
    let active = first.slice();
    for (let index = 0; index < text.length; index += 1) {
      const code = text.charCodeAt(index);
      const next = empty();
      for (let word = 0; word < wordCount; word += 1) {
        let bits = active[word];
        while (bits !== 0) {
          const lowest = bits & -bits;
          const stateIndex = (word << 5) + (31 - Math.clz32(lowest));
          if (stateMatches(states[stateIndex], text, index, code)) {
            const bounds = advanceBounds[stateIndex];
            if (bounds !== null) orBits(next, advance[stateIndex], bounds[0], bounds[1]);
          }
          bits &= bits - 1;
        }
      }
      active = next;
    }
    return (active[acceptWord] & acceptBit) !== 0;
  };
}

function normalizePath(filePath) {
  let normalized = String(filePath);
  if (normalized.includes('\\')) normalized = normalized.replace(/\\/g, '/');
  if (normalized.startsWith('./')) normalized = normalized.slice(2);
  return normalized;
}

/**
 * True when a normalized path matches. Plain text at the end of a pattern, such as
 * ".py", has to end the path as well. Most paths fail there, without the expression.
 */
function matchesNormalized(normalized, pattern) {
  let glob = cache.get(pattern);
  if (glob === undefined) {
    const regexp = globToRegExp(pattern);
    let matcher;
    try {
      matcher = compileGlobMatcher(normalizedPatternSource(pattern), pattern);
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      matcher = (text) => regexp.test(text);
    }
    glob = {
      matcher,
      ending: pattern.split(/[*?{}[\]/\\]/).at(-1),
      regexp,
    };
    cache.set(pattern, glob);
  }
  return normalized.endsWith(glob.ending) && glob.matcher(normalized);
}

/**
 * Test a repository relative path against a glob pattern.
 * @param {string} filePath
 * @param {string} pattern
 * @returns {boolean}
 */
export function matchesGlob(filePath, pattern) {
  return matchesNormalized(normalizePath(filePath), pattern);
}

/**
 * True when at least one pattern matches.
 * @param {string} filePath
 * @param {Iterable<string>} patterns
 * @returns {boolean}
 */
export function matchesAnyGlob(filePath, patterns) {
  const normalized = normalizePath(filePath);
  for (const pattern of patterns) {
    if (matchesNormalized(normalized, pattern)) return true;
  }
  return false;
}

/**
 * Throw when a pattern cannot be parsed. Used by config validation.
 * @param {string} pattern
 */
export function assertValidGlob(pattern) {
  globToRegExp(pattern);
}

/**
 * Finds files that a workflow_run job downloads from the build that triggered
 * it and then runs.
 *
 * A job is followed step by step. Untrusted downloads mark a folder, and a
 * command counts when it runs a file or a project from a marked folder.
 * Reading a file is fine. Paths are compared as folders, never as text, and
 * the parts that only the runner knows, such as `runner.temp`, stay symbols.
 *
 * Pure module: it runs nothing and reads no files.
 */

import { analyzeShellTaint, assignmentInfo } from './expression-taint.mjs';
import { describeExpression, findExpressions } from './expressions.mjs';
import { lowerWord, mapEntries, resolveNode, scalarNode } from './yaml-reader.mjs';
import { posixShellScope } from './workflow-steps.mjs';

const MAX_NESTED_SHELLS = 3;
// Longer values are treated as unknown, so repeated or doubling variables stay cheap.
const MAX_TEXT = 4096;
const MAX_SEGMENTS = 100;
const MAX_CONDITION = 10_000;
const MAX_NEEDS = 100_000;
const MAX_FED_TOKENS = 1000;
// All scripts of a file together. An alias can use one long script many times.
const MAX_SCRIPT_CHARACTERS = 4_000_000;

// Private characters stand for text that is not known here. A path can start
// with the workspace, with a named place, or with something unknown.
const WORKSPACE = '\ue000';
const NAMED = '\ue001';
const UNKNOWN = '\ue002';
const FIRST_EXPRESSION = 0xe100;
const LAST_EXPRESSION = 0xe7ff;
const EXPRESSION_RUN = /([\ue100-\ue7ff])\1*/g;

/** Move such characters out of the way when a file really holds them. The length stays the same. */
const plainText = (text) => text.replace(/[\ue000-\ue7ff]/g, (char) => String.fromCharCode(char.charCodeAt(0) + 0x800));

const LIMIT = { code: 'shell-parser-work-limit', message: 'scripts of this workflow are too long together; later ones were not searched for files from artifacts' };

const REDIRECTIONS = new Set(['<', '>', '>>', '<<', '<<-', '>|', '<>', '<<<', '&>', '&>>']);
const RESERVED = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'time', '{', '}', 'done', 'fi', 'esac']);
const DECLARATIONS = new Set(['export', 'readonly', 'declare', 'local']);
const WRAPPERS = new Set(['sudo', 'env', 'command', 'exec', 'nohup', 'nice', 'timeout', 'stdbuf', 'setsid']);
const WRAPPER_VALUES = new Set(['-u', '-g', '-n', '-k', '-s', '--user', '--group', '--unset', '--signal', '--kill-after']);

const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh']);
const NONE = new Set();
// Options that take a value, options whose value is a file that runs, options
// that replace the file by code or a module name, and options that only check
// the syntax of the file. "perl -c" is no such check, because it runs BEGIN blocks.
const INTERPRETERS = [
  [/^(?:node|nodejs)$/, { values: new Set(['-C', '--conditions', '--env-file', '--env-file-if-exists']), files: new Set(['-r', '--require', '--import', '--loader', '--experimental-loader']), code: /^(?:-e|-p|-pe|--eval|--print)$/, checks: /^(?:-c|--check)$/ }],
  // "-m" looks for the module in the current folder first, unless -I or -P is given.
  [/^python(?:\d+(?:\.\d+)?)?$/, { values: new Set(['-W', '-X']), files: NONE, code: /^-[A-Za-z]*c$/, module: /^-[bBdEhiIOPqsSuvVx]*m/, isolated: /^-[bBdEhiOqsSuvVx]*[IP]/ }],
  [/^ruby$/, { values: new Set(['-I']), files: new Set(['-r']), code: /^-[a-z]*e$/, checks: /^-[lnpsSuvwy]*c/ }],
  [/^perl$/, { values: new Set(['-I']), files: NONE, code: /^-[A-Za-z]*[eE]$/ }],
  [/^php$/, { values: new Set(['-c', '-d']), files: NONE, code: /^-r$/, checks: /^-l$/ }],
  [/^(?:tsx|ts-node)$/, { values: new Set(['-P', '--project', '--tsconfig', '--env-file', '--env-file-if-exists']), files: new Set(['-r', '--require', '--import']), code: /^(?:-e|-p|--eval|--print)$/ }],
];
// Letters in front of an option that takes a value, such as the f in "-xzf name".
const TAR_LETTERS = '[^-bCfFgHIKLNTVX]*';
const TAR_VALUES = /[bCfFgHIKLNTVX]/g;
const TAR_UNPACKS = new RegExp(`^(?:-${TAR_LETTERS}x|--extract$|--get$)`);
const TAR_PRINTS = new RegExp(`^(?:-${TAR_LETTERS}O|--to-stdout$)`);
// The output folder, attached ("-Cout") or in the next word ("-xzC out").
const TAR_FOLDER = new RegExp(`^(?:-${TAR_LETTERS}C|--directory(?:=|$))(.*)$`, 's');
const UNZIP_FOLDER = /^-[^-dPx]*d(.*)$/s;
// Lists, tests or prints an archive and writes no files.
const UNZIP_READS = /^-[^-dPx]*[cltpvzZ]/;

const SHELL_OPTIONS = { values: { has: (text) => /^[-+][A-Za-z]*[oO]$/.test(text) }, files: new Set(['--rcfile', '--init-file']), code: /^-[A-Za-z]*c$/, checks: /^-[A-Za-z]*n[A-Za-z]*$/ };

// Subcommands that run scripts of the project in the current folder.
const PACKAGE_MANAGERS = {
  npm: { folder: ['--prefix', '-C'], runs: /^(?:ci|clean-install|i|install|add|it|install-test|run|run-script|t|test|start|stop|restart|exec|x|rebuild|pack|publish|version)$/ },
  pnpm: { folder: ['--dir', '-C'], runs: /^(?!(?:audit|config|licenses|list|ls|outdated|store|view|why)$)/ },
  yarn: { folder: ['--cwd'], runs: /^(?!(?:audit|cache|config|info|licenses|list|outdated|versions|why)$)/, alone: true },
};

// Any other name comes from the registry or from GitHub, also when a folder has the same name.
const LOCAL_PACKAGE = /^[./~\ue000-\ue002]|\.(?:tgz|tar|tar\.gz)$/i;

/** Event names that no pull request from a fork can cause. */
const TRUSTED_EVENTS = '(?:push|schedule|workflow_dispatch|repository_dispatch|release|create|delete|merge_group)';
const RUN = 'github\\.event\\.workflow_run';
const GUARD = new RegExp(
  '^(?:' +
    [
      `${RUN}\\.event\\s*==\\s*'${TRUSTED_EVENTS}'`,
      `'${TRUSTED_EVENTS}'\\s*==\\s*${RUN}\\.event`,
      `${RUN}\\.head_repository\\.full_name\\s*==\\s*github\\.repository`,
      `github\\.repository\\s*==\\s*${RUN}\\.head_repository\\.full_name`,
      `${RUN}\\.head_repository\\.id\\s*==\\s*github\\.repository_id`,
      `github\\.repository_id\\s*==\\s*${RUN}\\.head_repository\\.id`,
    ].join('|') +
    ')$',
  'i'
);

const SUCCESS = /^success\s*\(\s*\)$/i;

/** Split a condition at an operator that stands outside quotes and parentheses. */
function splitCondition(text, operator) {
  const parts = [];
  let depth = 0;
  let quoted = false;
  let start = 0;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (char === "'") quoted = !quoted;
    if (quoted) continue;
    if (char === '(') depth += 1;
    else if (char === ')') depth -= 1;
    else if (depth === 0 && text.startsWith(operator, index)) {
      parts.push(text.slice(start, index));
      index += operator.length - 1;
      start = index + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

/** The text without a pair of parentheses around all of it, or null when there is none. */
function withoutParentheses(text) {
  if (!text.startsWith('(') || !text.endsWith(')')) return null;
  let depth = 0;
  let quoted = false;
  for (let index = 0; index < text.length - 1; index += 1) {
    const char = text[index];
    if (char === "'") quoted = !quoted;
    if (quoted) continue;
    if (char === '(') depth += 1;
    else if (char === ')') depth -= 1;
    if (depth === 0) return null;
  }
  return text.slice(1, -1);
}

/** True when a condition can only hold together with a part that matches. A form that is not known does not count. */
function requires(condition, pattern, depth = 0) {
  const text = condition.trim();
  if (depth > 20) return false;
  const choices = splitCondition(text, '||');
  if (choices.length > 1) return choices.every((part) => requires(part, pattern, depth + 1));
  const parts = splitCondition(text, '&&');
  if (parts.length > 1) return parts.some((part) => requires(part, pattern, depth + 1));
  const inner = withoutParentheses(text);
  return inner === null ? pattern.test(text) : requires(inner, pattern, depth + 1);
}

/** Text of the conditions of a job or step. */
function conditions(node) {
  return mapEntries(node, 'if').map((entry) => scalarNode(entry.value)?.value.trim() ?? '');
}

// Answers for conditions, because many jobs and steps can share one long text.
const GUARD_ANSWERS = new Map();
const SKIP_ANSWERS = new Map();

function answer(answers, text, find) {
  if (!answers.has(text)) answers.set(text, find(text));
  return answers.get(text);
}

/** True when a condition as it stands in the file, with or without ${{ }}, requires a part that matches. */
function conditionRequires(text, pattern) {
  if (text.length > MAX_CONDITION) return false;
  const [found] = findExpressions(text);
  if (found === undefined) return requires(text, pattern);
  // Text around an expression makes the condition a string, which is always true.
  return found.start === 0 && found.end === text.length && requires(found.text, pattern);
}

function hasGuard(node) {
  return conditions(node).some((text) => answer(GUARD_ANSWERS, text, () => conditionRequires(text, GUARD)));
}

/**
 * True when a job can run although a job it needs was skipped. GitHub adds
 * success() to a condition without a status function, and a skipped job makes
 * success() false. So a condition with one is only safe when it requires success().
 */
function runsAfterSkippedJobs(node) {
  return conditions(node).some((text) => answer(SKIP_ANSWERS, text, () =>
    text.length > MAX_CONDITION ||
    (/\b(?:always|failure|cancelled|success)\s*\(/i.test(text.replace(/'[^']*'/g, "''")) && !conditionRequires(text, SUCCESS))));
}

/**
 * Names of the jobs that only run for trusted builds: by their own condition,
 * or because they need such a job and GitHub skips them together with it.
 */
function guardedJobs(root) {
  const nodes = new Map();
  const dependents = new Map();
  let needs = 0;
  for (const jobs of mapEntries(root, 'jobs')) {
    for (const job of resolveNode(jobs.value)?.entries ?? []) {
      const name = scalarNode(job.key)?.value;
      if (name === undefined) continue;
      nodes.set(name, job.value);
      const needed = resolveNode(mapEntries(job.value, 'needs').at(-1)?.value ?? null);
      for (const item of needed?.kind === 'seq' ? needed.items : [needed]) {
        needs += 1;
        const other = scalarNode(item)?.value;
        if (other === undefined || needs > MAX_NEEDS) break;
        if (!dependents.has(other)) dependents.set(other, []);
        dependents.get(other).push(name);
      }
    }
  }
  const guarded = new Set([...nodes.keys()].filter((name) => hasGuard(nodes.get(name))));
  // A set also visits what is added on the way.
  for (const name of guarded) {
    for (const other of dependents.get(name) ?? []) {
      if (!guarded.has(other) && !runsAfterSkippedJobs(nodes.get(other))) guarded.add(other);
    }
  }
  return guarded;
}

function readsTriggeringRun(paths) {
  return paths.some((path) => path[0] === 'github' && path[1] === 'event' && path[2] === 'workflow_run');
}

/** A folder or file as segments. The first one says where the path starts. Null when that is not known. */
function toPlace(text, folder) {
  let place;
  let rest = text;
  if (text.startsWith(WORKSPACE)) {
    place = [WORKSPACE];
    rest = text.slice(1);
  } else if (text.startsWith('/')) {
    place = ['/'];
  } else if (text === '~' || text.startsWith('~/')) {
    place = [`${NAMED}home`];
    rest = text.slice(1);
  } else if (text.startsWith(NAMED)) {
    const end = text.indexOf('/');
    place = [end === -1 ? text : text.slice(0, end)];
    rest = end === -1 ? '' : text.slice(end);
  } else if (text.startsWith(UNKNOWN) || folder === null) {
    return null;
  } else {
    place = [...folder];
  }
  for (const segment of rest.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment !== '..') place.push(segment);
    else if (place.length === 1 || /[\ue001\ue002]/.test(place.at(-1))) return null;
    else place.pop();
    if (place.length > MAX_SEGMENTS) return null;
  }
  return place;
}

/** Marked folders as a tree, so a lookup only walks along the path and not over all downloads. */
class MarkedFolders {
  constructor() {
    this.root = { children: new Map() };
    this.time = 0;
  }

  nodeOf(folder) {
    let node = this.root;
    for (const segment of folder) {
      if (!node.children.has(segment)) node.children.set(segment, { children: new Map(), markedAt: 0, cleanedAt: 0 });
      node = node.children.get(segment);
    }
    return node;
  }

  mark(folder, download) {
    const node = this.nodeOf(folder);
    node.download = download;
    node.markedAt = this.time += 1;
  }

  clean(folder) {
    this.nodeOf(folder).cleanedAt = this.time += 1;
  }

  /** The newest download over a place, unless the place was cleaned after it. */
  find(place) {
    let node = this.root;
    let newest;
    let cleanedAt = 0;
    for (const segment of place) {
      node = node.children.get(segment);
      if (node === undefined) break;
      if (node.markedAt > (newest?.markedAt ?? 0)) newest = node;
      cleanedAt = Math.max(cleanedAt, node.cleanedAt);
    }
    return newest !== undefined && newest.markedAt > cleanedAt ? newest.download : undefined;
  }
}

/** Literal env values of a step, job or workflow, by name. Aliases share the result. */
const ENV_NAMES = new WeakMap();
const NO_ENV = { exact: new Map(), lower: new Map() };

function envNames(node) {
  const map = resolveNode(mapEntries(node, 'env').at(-1)?.value ?? null);
  if (map?.kind !== 'map') return NO_ENV;
  if (!ENV_NAMES.has(map)) {
    const names = { exact: new Map(), lower: new Map() };
    for (const entry of map.entries) {
      const name = scalarNode(entry.key)?.value;
      const value = scalarNode(entry.value)?.value;
      if (name === undefined || value === undefined) continue;
      names.exact.set(name, value);
      names.lower.set(name.toLowerCase(), value);
    }
    ENV_NAMES.set(map, names);
  }
  return ENV_NAMES.get(map);
}

/** The working-directory that a job or workflow sets for its scripts. */
function defaultFolder(node) {
  for (const defaults of mapEntries(node, 'defaults')) {
    for (const run of mapEntries(defaults.value, 'run')) {
      const value = scalarNode(mapEntries(run.value, 'working-directory').at(-1)?.value ?? null)?.value;
      if (value !== undefined) return value;
    }
  }
  return undefined;
}

/** Parsed scripts by the node or word that holds them, and then by shell. */
const SCRIPTS = new WeakMap();

/** Tokens of a script. In the script of a step, characters stand for its expressions. */
function parseScript(script, shell, masks) {
  const expressions = [];
  let text = script;
  if (masks) {
    let masked = '';
    let copied = 0;
    for (const found of findExpressions(script)) {
      const code = FIRST_EXPRESSION + expressions.length;
      if (code > LAST_EXPRESSION) break;
      expressions.push(found);
      masked += plainText(script.slice(copied, found.start)) + String.fromCharCode(code).repeat(found.end - found.start);
      copied = found.end;
    }
    text = masked + plainText(script.slice(copied));
  }
  // Bodies of here-documents are data, and this reader leaves them out.
  const { tokens, diagnostics } = analyzeShellTaint(text, [], { shell });
  return { tokens, diagnostics, expressions };
}

const placeText = (place) => (place === null ? UNKNOWN : place.join('/'));

/** Follows the steps of one job. */
class JobReader {
  constructor(jobNode, workflow) {
    this.workflow = workflow;
    this.jobEnv = envNames(jobNode);
    this.workflowEnv = workflow.env;
    this.defaultFolder = defaultFolder(jobNode) ?? workflow.folder;
    this.downloads = new MarkedFolders();
    this.downloadFolders = new Map();
    this.findings = [];
  }

  // Values ---------------------------------------------------------------

  /**
   * Value of an env variable, or null. Level 0 is the step, 1 the job and 2 the
   * workflow. A value can only use variables of the levels above its own.
   */
  envText(name, kind, level) {
    for (let index = level; index < this.envs.length; index += 1) {
      const value = this.envs[index][kind].get(name);
      if (value === undefined) continue;
      // Kept for the step, because values can use each other many times.
      const key = `${index} ${kind} ${name}`;
      if (!this.envAnswers.has(key)) this.envAnswers.set(key, this.valueText(value, index + 1));
      return this.envAnswers.get(key);
    }
    return null;
  }

  /** What an expression stands for, as far as it matters for a path. */
  expressionText(expression, level = 0) {
    if (expression.length > MAX_TEXT) return UNKNOWN;
    const name = expression.replace(/\s+/g, '').toLowerCase();
    if (name === 'github.workspace') return WORKSPACE;
    if (name.startsWith('env.')) {
      const value = this.envText(name.slice(4), 'lower', level);
      if (value !== null) return value;
    }
    const output = /^steps\.([\w-]+)\.outputs\.download-path$/.exec(name);
    if (output !== null && this.downloadFolders.has(output[1])) return placeText(this.downloadFolders.get(output[1]));
    return NAMED + name.replaceAll('/', '|');
  }

  valueText(value, level = 0) {
    if (value.length > MAX_TEXT) return UNKNOWN;
    let text = '';
    let copied = 0;
    for (const found of findExpressions(value)) {
      text += plainText(value.slice(copied, found.start)) + this.expressionText(found.text, level);
      if (text.length > MAX_TEXT) return UNKNOWN;
      copied = found.end;
    }
    return (text + plainText(value.slice(copied))).trim();
  }

  variableText(name) {
    if (this.variables.has(name)) return this.variables.get(name);
    const value = this.envText(name, 'exact', 0);
    if (value !== null) return value;
    if (name === 'GITHUB_WORKSPACE') return WORKSPACE;
    if (name === 'RUNNER_TEMP') return `${NAMED}runner.temp`;
    if (name === 'HOME') return `${NAMED}home`;
    if (name === 'PWD') return placeText(this.folder);
    return `${NAMED}$${name}`;
  }

  wordText(word, from = 0) {
    let text = '';
    for (const part of word.parts) {
      if (part.kind === 'literal') {
        text += part.text.replace(EXPRESSION_RUN, (run) => this.expressionText(this.expressions[run.charCodeAt(0) - FIRST_EXPRESSION].text));
      } else if (part.kind === 'var' && part.name !== undefined) {
        text += this.variableText(part.name);
      } else if (part.kind === 'substitution' && part.tokens.length === 1 && part.tokens[0].text === 'pwd') {
        text += placeText(this.folder);
      } else {
        text += UNKNOWN;
      }
      if (text.length > MAX_TEXT) return UNKNOWN;
    }
    return from === 0 ? text : text.slice(from);
  }

  /** True when a word holds something of the run that triggered this workflow, such as its id. */
  namesTriggeringRun(word) {
    return word.parts.some((part) => {
      if (part.kind === 'literal') {
        return [...part.text.matchAll(EXPRESSION_RUN)].some((run) =>
          readsTriggeringRun(describeExpression(this.expressions[run[0].charCodeAt(0) - FIRST_EXPRESSION].text, this.scope).paths));
      }
      if (part.kind !== 'var') return false;
      if (this.variables.has(part.name)) return this.runVariables.has(part.name);
      return readsTriggeringRun(this.scope.get(String(part.name).toLowerCase())?.paths ?? []);
    });
  }

  // Marked folders -------------------------------------------------------

  mark(folder, position) {
    if (folder !== null) this.downloads.mark(folder, { folder, ...position });
  }

  /** The download that a file or folder comes from. */
  downloadOf(place) {
    return place === null ? undefined : this.downloads.find(place);
  }

  place(word) {
    return toPlace(this.wordText(word), this.folder);
  }

  report(download, label) {
    if (download === undefined) return;
    this.findings.push({ offset: this.commandStart, step: this.step, download, label, overWorkspace: download.folder.length === 1 && download.folder[0] === WORKSPACE });
  }

  // Steps ----------------------------------------------------------------

  readStep(step) {
    this.step = step;
    this.scope = step.scope;
    this.envs = [envNames(step.node), this.jobEnv, this.workflowEnv];
    this.envAnswers = new Map();
    this.folder = [WORKSPACE];
    const guarded = hasGuard(step.node);
    if (step.uses !== null) {
      this.readAction(step, guarded);
      return;
    }
    if (step.run === null || guarded || !posixShellScope(step).posix) return;
    this.folder = this.workingFolder(step);
    this.variables = new Map();
    this.runVariables = new Set();
    this.folders = [];
    this.expressions = [];
    this.readScript(step.run.text, step.run.node, 0, 0);
  }

  workingFolder(step) {
    const own = scalarNode(mapEntries(step.node, 'working-directory').at(-1)?.value ?? null)?.value;
    const text = own ?? this.defaultFolder;
    return text === undefined ? this.folder : toPlace(this.valueText(text), this.folder);
  }

  readAction(step, guarded) {
    const input = (name) => step.with.findLast((entry) => entry.name.toLowerCase() === name)?.value;
    const action = step.uses.split('@')[0].toLowerCase();
    const folder = toPlace(this.valueText(input('path') ?? ''), this.folder);
    const position = { line: step.usesLine, column: step.usesColumn };
    if (action === 'actions/download-artifact') {
      const id = scalarNode(mapEntries(step.node, 'id').at(-1)?.value ?? null)?.value;
      if (id !== undefined && folder !== null) this.downloadFolders.set(id.trim().toLowerCase(), folder);
      const paths = findExpressions(input('run-id') ?? '').flatMap((found) => describeExpression(found.text, step.scope).paths);
      if (!guarded && readsTriggeringRun(paths)) this.mark(folder, position);
    } else if (action === 'actions/checkout') {
      // A checkout cleans its folder first, unless it is told not to or may be skipped.
      const keeps = /^false$/i.test((input('clean') ?? '').trim()) || mapEntries(step.node, 'if').length > 0;
      if (!keeps && folder !== null) this.downloads.clean(folder);
    } else if (!guarded && (step.uses.startsWith('./') || step.uses.startsWith('../'))) {
      const download = this.downloadOf(toPlace(step.uses, this.folder));
      if (download === undefined) return;
      this.commandStart = null;
      this.report(download, step.uses);
    }
  }

  // Scripts --------------------------------------------------------------

  /**
   * Read a script. `source` is the node or word that holds it: many steps can
   * share one script, and it is only parsed once. `fixedStart` is where a
   * script inside a string is reported.
   */
  readScript(script, source, depth, fixedStart) {
    this.workflow.unread -= script.length;
    if (this.workflow.unread < 0) {
      this.workflow.diagnostics.set(LIMIT.code, LIMIT);
      return;
    }
    const shell = posixShellScope(this.step).shell ?? 'bash';
    if (!SCRIPTS.has(source)) SCRIPTS.set(source, new Map());
    const parsed = SCRIPTS.get(source);
    if (!parsed.has(shell)) parsed.set(shell, parseScript(script, shell, depth === 0));
    const { tokens, diagnostics, expressions } = parsed.get(shell);
    if (depth === 0) this.expressions = expressions;
    for (const diagnostic of diagnostics) this.workflow.diagnostics.set(diagnostic.code, diagnostic);
    this.readTokens(tokens, depth, depth === 0 ? null : fixedStart);
  }

  readTokens(tokens, depth, fixedStart) {
    const groups = [];
    let command = { words: [], input: [] };
    let pipe = [];
    let redirection = null;

    const finish = (piped) => {
      if (command.words.length > 0) {
        this.commandStart = fixedStart ?? command.words[0].start;
        this.readCommand(command, pipe, depth, fixedStart);
        pipe.push(command);
      }
      if (!piped) pipe = [];
      command = { words: [], input: [] };
      redirection = null;
    };

    for (let index = 0; index < tokens.length; index += 1) {
      const token = tokens[index];
      if (token.type === 'word') {
        if (redirection === null) command.words.push(token);
        else if (redirection === '<') command.input.push(token);
        redirection = null;
        continue;
      }
      const operator = token.operator;
      if (REDIRECTIONS.has(operator)) {
        // In "2>file" the number belongs to the redirection.
        const last = command.words.at(-1);
        if (last !== undefined && last.end === token.start && /^\d+$/.test(last.text)) command.words.pop();
        redirection = operator;
      } else if (operator === '&' && redirection !== null) {
        // ">&2" and "2>&1": the word behind it is a number.
      } else if (operator === '(') {
        const next = tokens[index + 1];
        if (command.words.length === 1 && next?.operator === ')') {
          // "name()" starts a function. Its body is read like any command.
          command = { words: [], input: [] };
          index += 1;
          continue;
        }
        groups.push({ command, pipe, folder: this.folder, from: index + 1, feeds: redirection === '<' });
        command = { words: [], input: [] };
        pipe = [];
        redirection = null;
      } else if (operator === ')') {
        const group = groups.pop();
        if (group === undefined) {
          // The pattern of a case branch.
          command = { words: [], input: [] };
          continue;
        }
        finish(false);
        ({ command, pipe, folder: this.folder } = group);
        // "source <(cat file)" runs what the group prints.
        if (group.feeds && index - group.from <= MAX_FED_TOKENS) {
          command.input.push(...tokens.slice(group.from, index).filter((item) => item.type === 'word'));
        }
      } else {
        finish(operator === '|' || operator === '|&');
      }
    }
    finish(false);
  }

  readCommand(command, pipe, depth, fixedStart) {
    for (const word of command.words) {
      for (const part of word.parts) {
        if (part.kind !== 'substitution') continue;
        const { commandStart, folder } = this;
        this.readTokens(part.tokens, depth, fixedStart);
        this.commandStart = commandStart;
        this.folder = folder;
      }
    }
    const words = this.withoutPrefixes(command.words);
    if (words.length === 0) return;
    const name = this.wordText(words[0]);
    const args = words.slice(1);
    const program = name.split('/').at(-1);

    if (name === 'popd') {
      this.folder = this.folders.pop() ?? null;
      return;
    }
    if (name === 'cd' || name === 'pushd') {
      if (name === 'pushd') this.folders.push(this.folder);
      const target = args.find((word) => !this.wordText(word).startsWith('-'));
      this.folder = target === undefined ? null : this.place(target);
      return;
    }
    if (name === 'gh') return this.readDownload(args);
    if (program === 'unzip' || program === 'tar') return this.readUnpacking(program, args);
    if (name === 'eval') {
      const download = args.flatMap((word) => this.printedWords(word)).map((word) => this.downloadOf(this.place(word))).find(Boolean);
      return this.report(download, 'eval');
    }
    if (name.includes('/')) {
      const download = this.downloadOf(toPlace(name, this.folder));
      if (download !== undefined) return this.report(download, this.label(words[0]));
    }
    if (name === 'source' || name === '.') {
      const [file] = args;
      return file === undefined ? this.runsInput(command, [], name) : this.runsFile(file);
    }
    if (SHELLS.has(program)) return this.readInterpreter(program, SHELL_OPTIONS, args, command, pipe, depth);
    const interpreter = INTERPRETERS.find(([pattern]) => pattern.test(program));
    if (interpreter !== undefined) return this.readInterpreter(program, interpreter[1], args, command, pipe, depth);
    if (program === 'make' || program === 'gmake') return this.readMake(program, args);
    if (Object.hasOwn(PACKAGE_MANAGERS, program)) this.readPackageManager(program, args);
  }

  /** Drop keywords, assignments, sudo, env and the like in front of the program. */
  withoutPrefixes(words) {
    let index = 0;
    let declares = false;
    while (index < words.length) {
      const text = words[index].text;
      const assignment = assignmentInfo(words[index]);
      index += 1;
      if (assignment !== null) {
        const value = this.wordText(words[index - 1], assignment.name.length + (assignment.appends ? 2 : 1));
        // "NAME=value program" sets it for that program only, which is close enough here.
        this.variables.set(assignment.name, value);
        if (this.namesTriggeringRun(words[index - 1])) this.runVariables.add(assignment.name);
        else this.runVariables.delete(assignment.name);
      } else if (DECLARATIONS.has(text)) {
        declares = true;
      } else if (WRAPPERS.has(text)) {
        // "command -v name" only looks the name up.
        if (text === 'command' && /^-p?[vV]/.test(words[index]?.text ?? '')) return [];
        while (index < words.length && (words[index].text.startsWith('-') || (text === 'timeout' && /^\d/.test(words[index].text)))) {
          index += WRAPPER_VALUES.has(words[index].text) ? 2 : 1;
        }
      } else if (text === 'for') {
        // The first item stands for all of them.
        const [name, , item] = words.slice(index, index + 3);
        if (name !== undefined && item !== undefined) this.variables.set(name.text, this.wordText(item));
        return [];
      } else if (!RESERVED.has(text)) {
        return declares ? [] : words.slice(index - 1);
      }
    }
    return [];
  }

  label(word) {
    const text = this.wordText(word);
    return /[\ue000-\ue002]/.test(text) ? word.text.replaceAll('\u0000', '*').replace(EXPRESSION_RUN, '*') : text;
  }

  /** Words that a substitution such as $(cat file) reads. */
  printedWords(word) {
    return word.parts.flatMap((part) => (part.kind === 'substitution' ? part.tokens.filter((token) => token.type === 'word') : []));
  }

  runsFile(word) {
    this.report(this.downloadOf(this.place(word)), this.label(word));
  }

  /** The program runs its input: "bash < file", "cat file | bash" and "source <(cat file)". */
  runsInput(command, pipe, program) {
    const words = [...command.input, ...pipe.flatMap((earlier) => [...earlier.words.slice(1), ...earlier.input])];
    const source = words.find((word) => this.downloadOf(this.place(word)) !== undefined);
    if (source !== undefined) this.report(this.downloadOf(this.place(source)), `${program} with ${this.label(source)}`);
    // What comes out of the program is its own output and no longer the file.
    pipe.length = 0;
  }

  readInterpreter(program, options, args, command, pipe, depth) {
    let isolated = false;
    let checks = false;
    for (let index = 0; index < args.length; index += 1) {
      const text = this.wordText(args[index]);
      if (options.isolated?.test(text)) isolated = true;
      if (options.module?.test(text)) {
        const module = text.replace(options.module, '') || (args[index + 1] === undefined ? '' : this.label(args[index + 1]));
        if (!isolated) this.report(this.downloadOf(this.folder), `${program} -m ${module}`.trim());
        return;
      }
      // The file itself does not run then, but a file that is loaded before it does.
      if (options.checks?.test(text)) checks = true;
      if (options.code.test(text)) {
        if (checks) return;
        const code = args[index + 1];
        if (code === undefined || !SHELLS.has(program)) return;
        const printed = this.printedWords(code).find((word) => this.downloadOf(this.place(word)) !== undefined);
        if (printed !== undefined) this.runsFile(printed);
        else if (depth < MAX_NESTED_SHELLS) {
          const { commandStart, folder } = this;
          this.readScript(code.parts.map((part) => (part.kind === 'literal' ? part.text : part.kind === 'var' ? `\${${part.name}}` : UNKNOWN)).join(''), code, depth + 1, commandStart);
          this.folder = folder;
        }
        return;
      }
      const equals = text.startsWith('--') ? text.indexOf('=') : -1;
      if (equals > 0 && options.files.has(text.slice(0, equals))) {
        this.report(this.downloadOf(toPlace(text.slice(equals + 1), this.folder)), this.label(args[index]));
      } else if (options.files.has(text)) {
        if (args[index + 1] !== undefined) this.runsFile(args[index + 1]);
        index += 1;
      } else if (options.values.has(text)) index += 1;
      else if (text === '-' || text === '-s') break;
      else if (text === '--') {
        if (args[index + 1] !== undefined && !checks) this.runsFile(args[index + 1]);
        return;
      } else if (!text.startsWith('-') && !text.startsWith('+')) {
        if (!checks) this.runsFile(args[index]);
        return;
      }
    }
    if (!checks) this.runsInput(command, pipe, program);
  }

  readMake(program, args) {
    let folder = this.folder;
    const files = [];
    for (let index = 0; index < args.length; index += 1) {
      const text = this.wordText(args[index]);
      const option = /^(?:(-C|-f)(.*)|(--directory|--file|--makefile)(?:=(.*))?)$/s.exec(text);
      if (option === null) continue;
      let value = option[1] === undefined ? option[4] : option[2] || undefined;
      if (value === undefined && args[index + 1] !== undefined) value = this.wordText(args[(index += 1)]);
      if (value === undefined) continue;
      if (option[1] === '-C' || option[3] === '--directory') folder = toPlace(value, folder);
      else files.push(value);
    }
    const download = files.map((file) => this.downloadOf(toPlace(file, folder))).find(Boolean) ?? (files.length === 0 ? this.downloadOf(folder) : undefined);
    this.report(download, program);
  }

  readPackageManager(program, args) {
    const manager = PACKAGE_MANAGERS[program];
    let folder = this.folder;
    let subcommand = null;
    let installed;
    let isGlobal = false;
    for (let index = 0; index < args.length; index += 1) {
      const text = this.wordText(args[index]);
      if (text === '--') break;
      const option = manager.folder.find((name) => text === name || text.startsWith(`${name}=`));
      if (option !== undefined) {
        const value = text === option ? this.wordText(args[(index += 1)] ?? { parts: [] }) : text.slice(option.length + 1);
        folder = toPlace(value, this.folder);
      } else if (text === '--ignore-scripts' || text === '--version' || text === '-v' || text === '--help') return;
      else if (text === '--global' || text === '-g') isGlobal = true;
      else if (text.startsWith('-')) continue;
      else if (subcommand === null) subcommand = text;
      // A package file or folder from the artifact brings its own scripts.
      else if (/^(?:i|install|add)$/.test(subcommand) && LOCAL_PACKAGE.test(text)) installed ??= this.downloadOf(this.place(args[index]));
    }
    if (subcommand === null ? manager.alone !== true : !manager.runs.test(subcommand)) return;
    // A global install does not run the scripts of the project in the folder.
    this.report((isGlobal ? undefined : this.downloadOf(folder)) ?? installed, subcommand === null ? program : `${program} ${subcommand}`);
  }

  /** gh run download <run-id> [--dir folder] */
  readDownload(args) {
    if (args[0]?.text !== 'run' || args[1]?.text !== 'download') return;
    let folder = this.folder;
    let untrusted = false;
    for (let index = 2; index < args.length; index += 1) {
      const text = this.wordText(args[index]);
      if (text === '-D' || text === '--dir') folder = args[index + 1] === undefined ? null : this.place(args[(index += 1)]);
      else if (/^(?:--dir=|-D)/.test(text)) folder = toPlace(text.replace(/^(?:--dir=|-D=?)/, ''), this.folder);
      else if (['-n', '--name', '-p', '--pattern', '-R', '--repo'].includes(text)) index += 1;
      else if (!text.startsWith('-')) untrusted ||= this.namesTriggeringRun(args[index]);
    }
    if (untrusted) this.mark(folder, { offset: this.commandStart, run: this.step.run });
  }

  /** An archive from a marked folder marks the folder it is unpacked to. */
  readUnpacking(program, args) {
    const texts = args.map((word) => this.wordText(word));
    // Where the output folder stands after a first word without a dash, as in "tar xfC name out".
    let folderIndex = -1;
    if (program === 'unzip') {
      if (texts.some((text) => UNZIP_READS.test(text))) return;
    } else {
      // The first word can do without a dash: "tar xzf name".
      if (texts.length > 0 && !texts[0].startsWith('-')) {
        folderIndex = (texts[0].match(TAR_VALUES) ?? []).lastIndexOf('C') + 1 || -1;
        texts[0] = `-${texts[0]}`;
      }
      if (!texts.some((text) => TAR_UNPACKS.test(text)) || texts.some((text) => TAR_PRINTS.test(text))) return;
    }
    const pattern = program === 'unzip' ? UNZIP_FOLDER : TAR_FOLDER;
    let folder = folderIndex < args.length ? this.folder : null;
    let download;
    for (let index = folderIndex === -1 ? 0 : 1; index < args.length; index += 1) {
      const text = texts[index];
      const option = pattern.exec(text);
      if (index === folderIndex) folder = this.place(args[index]);
      else if (option !== null && option[1] !== '') folder = toPlace(option[1], this.folder);
      else if (option !== null) folder = args[index + 1] === undefined ? null : this.place(args[(index += 1)]);
      else download ??= this.downloadOf(toPlace(text.replace(/^--file=/, ''), this.folder));
    }
    if (download === undefined || folder === null || this.downloadOf(folder) !== undefined) return;
    const { line, column, offset, run } = download;
    this.mark(folder, { line, column, offset, run });
  }
}

function runsAfterWorkflow(root) {
  return mapEntries(root, 'on').some((entry) => {
    const value = resolveNode(entry.value);
    const names = value?.kind === 'map' ? value.entries.map((item) => item.key) : value?.kind === 'seq' ? value.items : [entry.value];
    return names.some((node) => lowerWord(scalarNode(node)) === 'workflow_run');
  });
}

/**
 * Commands that run a file from an artifact of the triggering run.
 * @returns {{
 *   findings: {step: object, offset: number|null, label: string, overWorkspace: boolean, download: object}[],
 *   diagnostics: {code: string, message: string}[],
 * }}
 */
export function collectArtifactExecution(model) {
  // The answers are only kept for one file.
  GUARD_ANSWERS.clear();
  SKIP_ANSWERS.clear();
  const workflows = new Map();
  for (const step of model.steps) {
    if (step.jobNode === null) continue;
    const root = step.workflowNode;
    if (!workflows.has(root)) {
      const runs = runsAfterWorkflow(root);
      workflows.set(root, runs ? { env: envNames(root), folder: defaultFolder(root), guarded: guardedJobs(root), jobs: new Map(), diagnostics: new Map(), unread: MAX_SCRIPT_CHARACTERS } : null);
    }
    const workflow = workflows.get(root);
    if (workflow === null || workflow.guarded.has(step.jobName)) continue;
    // By name, because two jobs can share one node through an alias.
    if (!workflow.jobs.has(step.jobName)) workflow.jobs.set(step.jobName, new JobReader(step.jobNode, workflow));
    workflow.jobs.get(step.jobName).readStep(step);
  }
  const read = [...workflows.values()].filter((workflow) => workflow !== null);
  return {
    findings: read.flatMap((workflow) => [...workflow.jobs.values()].flatMap((reader) => reader.findings)),
    diagnostics: read.flatMap((workflow) => [...workflow.diagnostics.values()]),
  };
}

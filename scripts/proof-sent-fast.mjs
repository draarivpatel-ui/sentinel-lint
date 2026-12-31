import { spawnSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const BEFORE_FAST = '249806e3fe6f5a34d1e251faed053af34c0b56df';
const BEFORE_REPAIR = 'a75377b067288f9b4b66ad8471e220761ce58230';
const PROJECTS = [
  { repo: 'apache/superset', benchmark: true },
  { repo: 'n8n-io/n8n', benchmark: true },
  { repo: 'nocodb/nocodb', benchmark: true },
  { repo: 'grafana/grafana', benchmark: true },
  { repo: 'python-gitlab/python-gitlab', benchmark: false },
  { repo: 'NARKOZ/gitlab', benchmark: false },
  { repo: 'actions/checkout', benchmark: false },
  { repo: 'docker/setup-buildx-action', benchmark: false },
  { repo: 'hashicorp/setup-terraform', benchmark: false },
  { repo: 'release-drafter/release-drafter', benchmark: false },
];

const root = process.cwd();
const work = path.join(os.tmpdir(), `sent-fast-proof-${process.pid}`);
const emptyConfig = path.join(work, 'empty.json');
let outputNumber = 0;

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 20 * 1024 * 1024,
    timeout: options.timeout ?? 120000,
    ...options,
  });
  if (result.error !== undefined) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(' ')} failed with ${result.status}\n${result.stdout}\n${result.stderr}`);
  }
  return result.stdout;
}

async function remove(dir) {
  await fs.rm(dir, { recursive: true, force: true });
}

async function prepareWorktree(ref, name) {
  const have = spawnSync('git', ['cat-file', '-e', `${ref}^{commit}`], { cwd: root, encoding: 'utf8' });
  if (have.status !== 0) run('git', ['fetch', '--depth', '1', 'origin', ref], { timeout: 120000 });
  const dest = path.join(work, `scanner-${name}`);
  run('git', ['worktree', 'add', '--detach', dest, ref], { timeout: 120000 });
  return dest;
}

function normalize(report) {
  const finding = (entry) => [entry.ruleId, entry.file, entry.line, entry.column, entry.severity, entry.message];
  const diagnostic = (entry) => [entry.code, entry.ruleId ?? '', entry.message];
  return {
    findings: report.findings.map(finding).map((entry) => JSON.stringify(entry)).sort(),
    diagnostics: report.diagnostics.map(diagnostic).map((entry) => JSON.stringify(entry)).sort(),
    incomplete: report.incomplete.map((entry) => JSON.stringify(entry)).sort(),
  };
}

function multisetDifference(left, right) {
  const counts = new Map();
  for (const entry of left) counts.set(entry, (counts.get(entry) ?? 0) + 1);
  for (const entry of right) counts.set(entry, (counts.get(entry) ?? 0) - 1);
  const onlyLeft = [];
  const onlyRight = [];
  for (const [entry, count] of counts) {
    for (let index = 0; index < Math.abs(count); index += 1) (count > 0 ? onlyLeft : onlyRight).push(entry);
  }
  return { onlyLeft, onlyRight };
}

function compareNormal(left, right) {
  const result = { same: true, sections: {} };
  for (const section of ['findings', 'diagnostics', 'incomplete']) {
    const diff = multisetDifference(left[section], right[section]);
    const same = diff.onlyLeft.length === 0 && diff.onlyRight.length === 0;
    result.sections[section] = {
      same,
      onlyBefore: diff.onlyLeft.length,
      onlyAfter: diff.onlyRight.length,
      examplesBefore: diff.onlyLeft.slice(0, 5),
      examplesAfter: diff.onlyRight.slice(0, 5),
    };
    result.same &&= same;
  }
  return result;
}

async function scan(scannerRoot, targetRoot) {
  outputNumber += 1;
  const output = path.join(work, `scan-${outputNumber}.json`);
  const started = performance.now();
  const result = spawnSync(process.execPath, [
    path.join(scannerRoot, 'bin', 'sentinel-lint.mjs'),
    'scan',
    targetRoot,
    '--format',
    'json',
    '--output',
    output,
    '--config',
    emptyConfig,
    '--fail-on',
    'off',
  ], {
    cwd: scannerRoot,
    encoding: 'utf8',
    maxBuffer: 20 * 1024 * 1024,
    timeout: 240000,
  });
  const ms = performance.now() - started;
  if (result.error !== undefined) throw result.error;
  if (result.status !== 0) {
    throw new Error(`scan of ${targetRoot} failed with ${result.status}\n${result.stdout}\n${result.stderr}`);
  }
  const report = JSON.parse(await fs.readFile(output, 'utf8'));
  await fs.rm(output, { force: true });
  return { ms, report, normal: normalize(report) };
}

async function cloneProject(repo, dest) {
  run('git', ['clone', '--depth', '1', '--filter=blob:none', `https://github.com/${repo}.git`, dest], { timeout: 600000 });
}

function cpuNow() {
  const { user, system } = process.cpuUsage();
  return (user + system) / 1000;
}

function runRegex(regex, text) {
  regex.lastIndex = 0;
  let count = 0;
  let match = regex.exec(text);
  while (match !== null) {
    count += 1;
    if (match[0].length === 0) regex.lastIndex += 1;
    match = regex.exec(text);
  }
  return count;
}

async function instrumentedCopy(source, dest) {
  await fs.cp(source, dest, {
    recursive: true,
    filter: (sourcePath) => !sourcePath.includes(`${path.sep}.git`),
  });
  const helperPath = path.join(dest, 'src', 'rules', 'helpers.mjs');
  let helper = await fs.readFile(helperPath, 'utf8');
  if (!helper.includes('const TOKEN_PATTERNS = Object.freeze([')) throw new Error('TOKEN_PATTERNS export point not found');
  helper = helper.replace('const TOKEN_PATTERNS = Object.freeze([', 'export const TOKEN_PATTERNS = Object.freeze([');
  await fs.writeFile(helperPath, helper);
  return dest;
}

async function tokenProfile(scannerRoot, projectRoot) {
  const copy = path.join(work, 'scanner-profile-copy');
  await instrumentedCopy(scannerRoot, copy);
  const helpers = await import(pathToFileURL(path.join(copy, 'src', 'rules', 'helpers.mjs')));
  const { walkRepository } = await import(pathToFileURL(path.join(copy, 'src', 'walk.mjs')));
  const { DEFAULT_CONFIG } = await import(pathToFileURL(path.join(copy, 'src', 'config.mjs')));
  const walked = await walkRepository(projectRoot, {
    include: [],
    exclude: [],
    maxFileSize: DEFAULT_CONFIG.maxFileSize,
    maxFiles: DEFAULT_CONFIG.maxFiles,
    fileTypes: {},
  });
  const patterns = helpers.TOKEN_PATTERNS;
  const any = new RegExp([...new Set(patterns.map(({ part }) => part))].join('|'));
  const rows = patterns.map(({ kind, part, regex }) => ({ kind, part, regex, ms: 0, matches: 0 }));
  let markedFiles = 0;
  let markedCharacters = 0;
  for (const file of walked.files) {
    const text = typeof file.text === 'string' ? file.text : '';
    if (text.length === 0 || !any.test(text)) continue;
    markedFiles += 1;
    markedCharacters += text.length;
    for (const row of rows) {
      const started = cpuNow();
      row.matches += runRegex(row.regex, text);
      row.ms += cpuNow() - started;
    }
  }
  rows.sort((left, right) => right.ms - left.ms);
  return {
    project: path.basename(projectRoot),
    filesScanned: walked.files.length,
    markedFiles,
    markedCharacters,
    totalMs: rows.reduce((sum, row) => sum + row.ms, 0),
    rows: rows.slice(0, 15).map(({ kind, part, ms, matches }) => ({ kind, part, ms: Math.round(ms * 10) / 10, matches })),
  };
}

async function cpuProfile(scannerRoot, targetRoot) {
  const profileDir = path.join(work, 'cpu-profile');
  await fs.mkdir(profileDir, { recursive: true });
  outputNumber += 1;
  const output = path.join(work, `scan-${outputNumber}.json`);
  const result = spawnSync(process.execPath, [
    '--cpu-prof',
    '--cpu-prof-dir',
    profileDir,
    '--cpu-prof-name',
    'scan.cpuprofile',
    path.join(scannerRoot, 'bin', 'sentinel-lint.mjs'),
    'scan',
    targetRoot,
    '--format',
    'json',
    '--output',
    output,
    '--config',
    emptyConfig,
    '--fail-on',
    'off',
  ], { cwd: scannerRoot, encoding: 'utf8', maxBuffer: 20 * 1024 * 1024, timeout: 240000 });
  if (result.error !== undefined) throw result.error;
  if (result.status !== 0) throw new Error(`profile scan failed with ${result.status}\n${result.stdout}\n${result.stderr}`);
  const profile = JSON.parse(await fs.readFile(path.join(profileDir, 'scan.cpuprofile'), 'utf8'));
  const totals = new Map();
  let samples = 0;
  for (const node of profile.nodes) {
    const hits = node.hitCount ?? 0;
    if (hits === 0) continue;
    samples += hits;
    const name = node.callFrame.functionName || '(anonymous)';
    const file = path.basename(node.callFrame.url || '(node)');
    const key = `${name} ${file}:${(node.callFrame.lineNumber ?? 0) + 1}`;
    totals.set(key, (totals.get(key) ?? 0) + hits);
  }
  return [...totals.entries()]
    .sort((left, right) => right[1] - left[1])
    .slice(0, 20)
    .map(([name, hits]) => ({ name, percent: Math.round((hits / Math.max(1, samples)) * 1000) / 10 }));
}

function makeRng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function pick(rng, list) {
  return list[Math.floor(rng() * list.length)];
}

function chars(rng, alphabet, length) {
  let out = '';
  for (let index = 0; index < length; index += 1) out += alphabet[Math.floor(rng() * alphabet.length)];
  return out;
}

const MIXED = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-';
const WORD = 'abcdefghijklmnopqrstuvwxyz0123456789_-';
const LOWER_DIGIT = 'abcdefghijklmnopqrstuvwxyz0123456789';
const HEX = '0123456789abcdef';

function routable(rng, firstLength = 27, versioned = true) {
  const suffix = chars(rng, LOWER_DIGIT, 9);
  return `${chars(rng, MIXED, firstLength)}.${versioned ? `${chars(rng, LOWER_DIGIT, 2)}.` : ''}${suffix}`;
}

function jwtBody(rng) {
  return `eyJ${chars(rng, MIXED, 10 + Math.floor(rng() * 12))}.eyJ${chars(rng, MIXED, 10 + Math.floor(rng() * 12))}.${chars(rng, MIXED, 20 + Math.floor(rng() * 20))}`;
}

function validGitLabToken(rng) {
  const classic = () => chars(rng, MIXED, 20);
  const pair = () => `${chars(rng, MIXED, 43)}.${chars(rng, MIXED, 43)}`;
  const choices = [
    ['gl' + 'pat-', () => pick(rng, [classic(), routable(rng), routable(rng, 27, false)])],
    ['gl' + 'oas-', () => chars(rng, MIXED, 64)],
    ['gl' + 'dt-', () => pick(rng, [classic(), routable(rng)])],
    [pick(rng, ['gl' + 'rt-', 'gl' + 'rtr-']), () => pick(rng, [classic(), `t${1 + Math.floor(rng() * 3)}_${classic()}`, routable(rng)])],
    ['GR' + '1348941', () => classic()],
    ['gl' + 'ptt-', () => chars(rng, MIXED, pick(rng, [20, 40]))],
    ['gl' + 'ft-', () => pick(rng, [`${chars(rng, HEX, 64)}-${chars(rng, '0123456789', 1 + Math.floor(rng() * 8))}`, classic()])],
    ['gl' + 'imt-', () => chars(rng, 'abcdefghijklmnopqrstuvwxyz0123456789', 20 + Math.floor(rng() * 6))],
    ['gl' + 'agent-', () => pick(rng, [chars(rng, MIXED, 50), routable(rng)])],
    ['gl' + 'wt-', () => routable(rng)],
    ['gl' + 'soat-', classic],
    ['gl' + 'ffct-', classic],
    ['gl' + 'hcat-', () => routable(rng, 23)],
    ['gl' + 'rct-', () => pick(rng, [classic(), routable(rng, 23)])],
    ['gl' + 'jsrt-', () => jwtBody(rng)],
    ['gl' + 'sat-', () => jwtBody(rng)],
    ['gl' + 'iamat-', () => jwtBody(rng)],
    ['gl' + 'iamrt-', pair],
    ['gl' + 'iamac-', pair],
  ];
  const [prefix, makeBody] = pick(rng, choices);
  const instanceLength = Math.floor(rng() * 22);
  const instance = instanceLength === 0 ? '' : `${chars(rng, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', instanceLength)}-`;
  return `${instance}${prefix}${makeBody()}`;
}

function validOtherToken(rng) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  const mixedRun = (length) => chars(rng, alpha, length);
  return pick(rng, [
    `AKIA${chars(rng, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', 16)}`,
    `gh${pick(rng, ['p', 'o', 'u', 's', 'r'])}_${mixedRun(36)}`,
    `github_pat_${mixedRun(22 + Math.floor(rng() * 10))}`,
    `xox${pick(rng, ['b', 'a', 'p', 'r', 's'])}-${mixedRun(10 + Math.floor(rng() * 12))}`,
    `${pick(rng, ['sk', 'rk'])}_live_${mixedRun(16 + Math.floor(rng() * 12))}`,
    `AIza${chars(rng, MIXED, 35)}`,
    `npm_${mixedRun(36)}`,
    `sk-ant-${chars(rng, MIXED, 20 + Math.floor(rng() * 12))}`,
    `sk-${mixedRun(32 + Math.floor(rng() * 12))}`,
    `hf_${mixedRun(30 + Math.floor(rng() * 8))}`,
    `napi_${mixedRun(64)}`,
  ]);
}

function nearGitLabToken(rng) {
  const valid = validGitLabToken(rng);
  const shape = rng();
  if (shape < 0.25) return valid.slice(0, Math.max(4, valid.length - 1 - Math.floor(rng() * 4)));
  if (shape < 0.5) return `${valid}${pick(rng, ['A', 'z', '0', '_', '-'])}`;
  if (shape < 0.75) return `x${valid}`;
  return valid.replace(/-/g, '_');
}

function randomLine(rng, index) {
  const kind = rng();
  let middle;
  if (kind < 0.18) middle = validGitLabToken(rng);
  else if (kind < 0.23) middle = validOtherToken(rng);
  else if (kind < 0.65) middle = nearGitLabToken(rng);
  else middle = `${chars(rng, WORD, 4 + Math.floor(rng() * 30))} ${chars(rng, WORD, 4 + Math.floor(rng() * 30))}`;
  return `case${index} ${middle} end`;
}

async function makeRandomCorpus() {
  const corpus = path.join(work, 'random-corpus');
  await fs.mkdir(corpus, { recursive: true });
  const rng = makeRng(0x5eed2026);
  let index = 0;
  for (let fileIndex = 0; fileIndex < 2000; fileIndex += 1) {
    const lines = [];
    for (let lineIndex = 0; lineIndex < 100; lineIndex += 1) {
      index += 1;
      lines.push(randomLine(rng, index));
    }
    await fs.writeFile(path.join(corpus, `cases-${String(fileIndex).padStart(4, '0')}.txt`), `${lines.join('\n')}\n`);
  }
  return corpus;
}

function median(values) {
  const sorted = [...values].sort((left, right) => left - right);
  return sorted[Math.floor(sorted.length / 2)];
}

function roundMs(value) {
  return Math.round(value) / 1000;
}

async function scanPairAndCompare(beforeScanner, afterScanner, target, label) {
  const before = await scan(beforeScanner, target);
  const after = await scan(afterScanner, target);
  const comparison = compareNormal(before.normal, after.normal);
  return { label, comparison, beforeMs: before.ms, afterMs: after.ms };
}

async function main() {
  await fs.mkdir(work, { recursive: true });
  await fs.writeFile(emptyConfig, '{}\n');
  const beforeRepair = await prepareWorktree(BEFORE_REPAIR, 'before-repair');
  const beforeFast = await prepareWorktree(BEFORE_FAST, 'before-fast');
  const candidate = root;
  const summary = {
    randomTexts: 200000,
    fixtures: [],
    random: null,
    realProjects: [],
    profile: null,
    cpuProfile: null,
    timingAim: {},
  };

  for (const fixture of ['examples/clean-repo', 'examples/vulnerable-repo', '.']) {
    const name = fixture === '.' ? 'sentinel-lint checkout' : fixture;
    summary.fixtures.push(await scanPairAndCompare(beforeRepair, candidate, path.join(root, fixture), name));
  }

  const corpus = await makeRandomCorpus();
  summary.random = await scanPairAndCompare(beforeRepair, candidate, corpus, '200000 generated token texts');

  let nocodbRoot = null;
  for (const project of PROJECTS) {
    const dest = path.join(work, 'projects', project.repo.replace('/', '__'));
    await fs.mkdir(path.dirname(dest), { recursive: true });
    await cloneProject(project.repo, dest);
    if (project.repo === 'nocodb/nocodb') nocodbRoot = dest;

    const correctnessBefore = await scan(beforeRepair, dest);
    const correctnessAfter = await scan(candidate, dest);
    const comparison = compareNormal(correctnessBefore.normal, correctnessAfter.normal);
    const result = {
      repo: project.repo,
      same: comparison.same,
      comparison,
      correctnessMs: { beforeRepair: roundMs(correctnessBefore.ms), afterRepair: roundMs(correctnessAfter.ms) },
    };

    if (project.benchmark) {
      const times = {
        beforeFast: [],
        beforeRepair: [correctnessBefore.ms],
        afterRepair: [correctnessAfter.ms],
      };
      times.beforeFast.push((await scan(beforeFast, dest)).ms);
      for (let round = 1; round < 3; round += 1) {
        times.beforeFast.push((await scan(beforeFast, dest)).ms);
        times.beforeRepair.push((await scan(beforeRepair, dest)).ms);
        times.afterRepair.push((await scan(candidate, dest)).ms);
      }
      result.timesSeconds = Object.fromEntries(Object.entries(times).map(([name, values]) => [name, values.map(roundMs)]));
      result.medianSeconds = Object.fromEntries(Object.entries(times).map(([name, values]) => [name, roundMs(median(values))]));
      result.changeFromBeforeRepair = `${Math.round(((median(times.afterRepair) / median(times.beforeRepair)) - 1) * 1000) / 10}%`;
      result.changeFromBeforeFast = `${Math.round(((median(times.afterRepair) / median(times.beforeFast)) - 1) * 1000) / 10}%`;
    }
    summary.realProjects.push(result);
    if (project.repo !== 'nocodb/nocodb') await remove(dest);
  }

  if (nocodbRoot !== null) {
    summary.profile = await tokenProfile(beforeRepair, nocodbRoot);
    summary.cpuProfile = await cpuProfile(beforeRepair, nocodbRoot);
    await remove(nocodbRoot);
  }

  summary.timingAim = Object.fromEntries(summary.realProjects.filter((entry) => entry.medianSeconds !== undefined).map((entry) => [
    entry.repo,
    {
      beforeFast: entry.medianSeconds.beforeFast,
      beforeRepair: entry.medianSeconds.beforeRepair,
      afterRepair: entry.medianSeconds.afterRepair,
      repairVersusBeforeFast: entry.changeFromBeforeFast,
      repairVersusBeforeRepair: entry.changeFromBeforeRepair,
    },
  ]));
  summary.allRealProjectsSame = summary.realProjects.every((entry) => entry.same);
  summary.allFixturesSame = summary.fixtures.every((entry) => entry.comparison.same);
  summary.randomSame = summary.random.comparison.same;

  console.log('PROOF_SUMMARY_BEGIN');
  console.log(JSON.stringify(summary, null, 2));
  console.log('PROOF_SUMMARY_END');
  if (!summary.allRealProjectsSame || !summary.allFixturesSame || !summary.randomSame) process.exitCode = 1;
}

try {
  await main();
} finally {
  await remove(work);
}

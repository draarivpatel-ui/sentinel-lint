import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { open, readFile, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { EXIT_CODES, UsageError, parseArgv, run } from '../src/cli.mjs';
import { formatReport } from '../src/reporters/index.mjs';
import { RULE_COUNT } from '../src/rules/index.mjs';
import { VERSION } from '../src/version.mjs';
import { CLEAN_TREE, captureStream, makeResult, makeTempDir, makeTree } from './helpers.mjs';

const API_URL = new URL('../src/rule-api.mjs', import.meta.url).href;

async function runCli(argv, cwd) {
  const stdout = captureStream();
  const stderr = captureStream();
  const code = await run(argv, { stdout, stderr, cwd });
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

const DIRTY_TREE = { 'SECURITY.md': '# Security\n', 'src/app.js': 'eval(input);\n' };

test('--version prints the package version', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['--version'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.equal(result.stdout.trim(), VERSION);
});

test('the version subcommand prints the package version', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['version'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.equal(result.stdout.trim(), VERSION);
});

test('--help prints usage and exit codes', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['--help'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.match(result.stdout, /Usage: sentinel-lint/);
  assert.match(result.stdout, /Exit codes: 0 clean/);
  assert.match(result.stdout, /--terminal\s+Shorthand for --format terminal/);
  assert.match(result.stdout, /off or none/);
  assert.match(result.stdout, /exits 0 after a complete\s+scan, otherwise 4/);
  assert.match(result.stdout, /The only built-in command that uses the network\. It asks api\.github\.com/);
  assert.match(result.stdout, /--fail-on off or none exits 0 whatever a scan finds or misses; usage and internal errors still fail/);
});

test('the help subcommand prints usage', async (t) => {
  const root = await makeTempDir(t);
  assert.match((await runCli(['help'], root)).stdout, /Commands:/);
});

test('an unknown option is a usage error', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['--nope'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /unknown option "--nope"/);
});

test('a missing scan path is a usage error', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['scan', 'missing-directory'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /scan path not found/);
});

test('a clean repository exits zero', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['scan', '.'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.match(result.stdout, /no findings/);
});


test('a stdout pipe that closes early does not print an EPIPE stack', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const bin = fileURLToPath(new URL('../bin/sentinel-lint.mjs', import.meta.url));
  const child = spawn(process.execPath, [bin, 'scan', '.', '--sarif'], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });
  await once(child.stdout, 'data');
  child.stdout.destroy();
  const [code] = await once(child, 'close');
  assert.equal(code, EXIT_CODES.findings);
  assert.doesNotMatch(stderr, /EPIPE|node:events/);
});

test('a stdout error that is not a closed pipe stays loud', async (t) => {
  if (process.platform === 'win32') {
    t.skip('the read only stdout form used here is Unix specific');
    return;
  }
  const root = await makeTree(t, DIRTY_TREE);
  const bin = fileURLToPath(new URL('../bin/sentinel-lint.mjs', import.meta.url));
  const readOnly = await open('/dev/null', 'r');
  const child = spawn(process.execPath, [bin, 'scan', '.'], { cwd: root, stdio: ['ignore', readOnly.fd, 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });
  const [code] = await once(child, 'close');
  await readOnly.close();
  assert.equal(code, EXIT_CODES.findings);
  assert.match(stderr, /EBADF/);
});

test('main attaches closed pipe handlers once', async () => {
  const cliUrl = new URL('../src/cli.mjs', import.meta.url).href;
  const script = `
    process.argv = [process.execPath, 'sentinel-lint', '--version'];
    const { main } = await import(${JSON.stringify(cliUrl)});
    for (let index = 0; index < 12; index += 1) await main();
    console.log('listeners', process.stdout.listenerCount('error'), process.stderr.listenerCount('error'));
  `;
  const child = spawn(process.execPath, ['--input-type=module', '--eval', script], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => {
    stdout += chunk;
  });
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });
  const [code] = await once(child, 'close');
  assert.equal(code, EXIT_CODES.ok);
  assert.match(stdout, /listeners 1 1/);
  assert.doesNotMatch(stderr, /MaxListenersExceededWarning/);
});

test('a repository with an error finding exits one', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /repo\/dangerous-eval/);
});

test('--fail-on critical ignores error findings', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--fail-on', 'critical'], root);
  assert.equal(result.code, EXIT_CODES.ok);
});

test('--fail-on off never fails the build', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  assert.equal((await runCli(['scan', '.', '--fail-on', 'off'], root)).code, EXIT_CODES.ok);
});

test('--fail-on none is an alias of off', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  assert.equal((await runCli(['scan', '.', '--fail-on', 'none'], root)).code, EXIT_CODES.ok);
});

test('--terminal is a shorthand for the terminal reporter', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--terminal'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /repo\/dangerous-eval/);
  assert.equal(result.stdout.trimStart().startsWith('{'), false);
});


test('terminal color follows an interactive stream unless disabled', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const runWithTerminal = async (argv = [], env = {}) => {
    const stdout = captureStream();
    stdout.isTTY = true;
    stdout.columns = 80;
    stdout.rows = 24;
    const stderr = captureStream();
    const code = await run(['scan', '.', ...argv], { stdout, stderr, cwd: root, env });
    return { code, stdout: stdout.text(), stderr: stderr.text() };
  };

  const colored = await runWithTerminal();
  assert.equal(colored.code, EXIT_CODES.findings);
  assert.match(colored.stdout, /\u001b\[31mERROR/);

  const disabled = await runWithTerminal([], { NO_COLOR: '1' });
  assert.equal(disabled.code, EXIT_CODES.findings);
  assert.doesNotMatch(disabled.stdout, /\u001b\[/);

  const forceZero = await runWithTerminal([], { FORCE_COLOR: '0' });
  assert.equal(forceZero.code, EXIT_CODES.findings);
  assert.doesNotMatch(forceZero.stdout, /\u001b\[/);

  const dumbTerminal = await runWithTerminal([], { TERM: 'dumb' });
  assert.equal(dumbTerminal.code, EXIT_CODES.findings);
  assert.doesNotMatch(dumbTerminal.stdout, /\u001b\[/);

  const forcedOff = await runWithTerminal(['--no-color']);
  assert.equal(forcedOff.code, EXIT_CODES.findings);
  assert.doesNotMatch(forcedOff.stdout, /\u001b\[/);
});

test('automatic terminal color stays out of report files', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const stdout = captureStream();
  stdout.isTTY = true;
  stdout.columns = 100;
  stdout.rows = 30;
  const stderr = captureStream();
  const code = await run(['scan', '.', '--output', 'terminal-report.txt'], { stdout, stderr, cwd: root, env: {} });
  assert.equal(code, EXIT_CODES.findings);
  const report = await readFile(path.join(root, 'terminal-report.txt'), 'utf8');
  assert.doesNotMatch(report, /\u001b\[/);
});

test('--format json writes a parseable report and a stderr summary', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--format', 'json'], root);
  const report = JSON.parse(result.stdout);
  assert.equal(report.reportVersion, 1);
  assert.equal(report.summary.findings, 1);
  assert.match(result.stderr, /sentinel-lint: 1 finding in \d+ files/);
});

test('--json is a shorthand for the JSON reporter', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--json'], root);
  assert.equal(JSON.parse(result.stdout).tool.name, 'sentinel-lint');
});

test('--sarif writes a SARIF 2.1.0 log', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--sarif'], root);
  const log = JSON.parse(result.stdout);
  assert.equal(log.version, '2.1.0');
  assert.equal(log.runs.length, 1);
  assert.equal(log.runs[0].results.length, 1);
});

test('a git config credential stays out of reports, fixes and baselines', async (t) => {
  const password = `synthetic-password-${'123'}`;
  const config = `# sentinel-ignore-file mistyped\n[remote "origin"]\n\turl = https://user:${password}@example.com/owner/repo.git\n`;
  const root = await makeTree(t, {
    ...CLEAN_TREE,
    '.git/config': config,
  });

  const text = await runCli(['scan', '.'], root);
  assert.equal(text.code, EXIT_CODES.findings);
  assert.match(text.stdout, /local \.git\/config file/);
  assert.match(text.stdout, /git remote set-url/);

  const json = await runCli(['scan', '.', '--json'], root);
  assert.equal(json.code, EXIT_CODES.findings);
  const report = JSON.parse(json.stdout);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].file, '.git/config');
  assert.equal(report.findings[0].ruleId, 'repo/hardcoded-token');
  assert.ok(report.diagnostics.some((diagnostic) => diagnostic.code === 'ignore-without-rule'));

  const sarif = await runCli(['scan', '.', '--sarif'], root);
  assert.equal(sarif.code, EXIT_CODES.findings);
  const [run] = JSON.parse(sarif.stdout).runs;
  assert.equal(run.results.length, 1);
  assert.equal(run.results[0].locations[0].physicalLocation.artifactLocation.uri, '.git/config');

  const fix = await runCli(['scan', '.', '--fix'], root);
  assert.equal(fix.code, EXIT_CODES.findings);
  assert.equal(await readFile(path.join(root, '.git', 'config'), 'utf8'), config);

  const baseline = await runCli(['scan', '.', '--write-baseline', 'baseline.json'], root);
  assert.equal(baseline.code, EXIT_CODES.ok);
  const baselineText = await readFile(path.join(root, 'baseline.json'), 'utf8');
  assert.match(baselineText, /"file": "\.git\/config"/);

  const everything = [text, json, sarif, fix, baseline].map((result) => result.stdout + result.stderr).join('\n') + baselineText;
  assert.equal(everything.includes(password), false);
});

test('--output writes the report to a file', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--sarif', '--output', 'report.sarif'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stderr, /wrote sarif report to report\.sarif/);
  const written = JSON.parse(await readFile(path.join(root, 'report.sarif'), 'utf8'));
  assert.equal(written.version, '2.1.0');
  assert.equal(result.stdout, '');
});

test('--output to a missing directory is a usage error, not an internal error', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--output', 'no/such/dir/report.txt'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.equal(result.stderr, 'sentinel-lint: could not write report file no/such/dir/report.txt: ENOENT\n');
  assert.equal(result.stdout, '');
  await assert.rejects(readFile(path.join(root, 'no/such/dir/report.txt'), 'utf8'));
});

test('--output to a directory is a usage error, not an internal error', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--output', '.'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /could not write report file \.: EISDIR/);
  assert.equal(result.stdout, '');
});

test('--output through a link that leaves the folder keeps its usage error', async (t) => {
  const base = await makeTree(t, { 'repo/a.txt': 'a\n', 'victim.txt': 'keep\n' });
  const root = path.join(base, 'repo');
  try {
    await symlink('../victim.txt', path.join(root, 'report.txt'));
  } catch (error) {
    if (process.platform === 'win32' && (error.code === 'EPERM' || error.code === 'EACCES')) {
      t.skip('this Windows account may not create links');
      return;
    }
    throw error;
  }
  const result = await runCli(['scan', '.', '--output', 'report.txt'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /goes through a link that leaves/);
  assert.equal(result.stdout, '');
  assert.equal(await readFile(path.join(base, 'victim.txt'), 'utf8'), 'keep\n');
});

test('--output - writes the report to stdout', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--json', '--output', '-'], root);
  assert.equal(JSON.parse(result.stdout).summary.findings, 1);
});

test('--quiet prints only the summary line', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--quiet'], root);
  assert.equal(result.stdout.includes('repo/dangerous-eval'), false);
  assert.match(result.stdout, /1 finding/);
});

test('--max-findings caps the terminal reporter', async (t) => {
  const root = await makeTree(t, {
    'SECURITY.md': '# Security\n',
    'src/app.js': 'eval(one);\ndocument.write(two);\n',
  });
  const result = await runCli(['scan', '.', '--max-findings', '1'], root);
  assert.match(result.stdout, /1 more finding not shown/);
});

test('an invalid --max-findings value is rejected', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['scan', '.', '--max-findings', '0'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /positive integer/);
});

test('malformed command line globs are usage errors even in an empty folder', async (t) => {
  const root = await makeTempDir(t);
  for (const option of ['--include', '--exclude']) {
    const result = await runCli(['scan', '.', option, 'src/[abc'], root);
    assert.equal(result.code, EXIT_CODES.usage);
    assert.match(result.stderr, new RegExp(`${option}.*invalid glob`));
    assert.equal(result.stdout, '');
  }
});

test('an included file list does not claim that an existing policy is missing', async (t) => {
  const root = await makeTree(t, DIRTY_TREE);
  const result = await runCli(['scan', '.', '--include', '**/*.js'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.doesNotMatch(result.stdout, /repo\/missing-security-policy/);
});

test('excluding docs does not hide a missing policy', async (t) => {
  const root = await makeTree(t, {
    'src/app.js': 'eval("x");\n',
    'docs/readme.md': '# docs\n',
  });
  const result = await runCli(['scan', '.', '--exclude', 'docs/**'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /repo\/missing-security-policy/);
});

test('an excluded disclosure policy still counts', async (t) => {
  const root = await makeTree(t, {
    'src/app.js': 'eval("x");\n',
    'docs/SECURITY.md': '# Security\n',
  });
  const result = await runCli(['scan', '.', '--exclude', 'docs/**'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.doesNotMatch(result.stdout, /repo\/missing-security-policy/);
});

test('an include list does not hide a missing policy', async (t) => {
  const root = await makeTree(t, { 'src/app.js': 'eval("x");\n' });
  const result = await runCli(['scan', '.', '--include', '**/*.js'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /repo\/missing-security-policy/);
});

test('an include list that matches nothing still reports a missing policy', async (t) => {
  const root = await makeTree(t, { 'src/app.js': 'eval("x");\n' });
  const result = await runCli(['scan', '.', '--include', '**/*.tf'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /repo\/missing-security-policy/);
});

test('a policy link outside the root does not count', async (t) => {
  const base = await makeTree(t, {
    'repo/src/app.js': 'eval("x");\n',
    'outside-policy.md': '# Security\n',
  });
  const root = path.join(base, 'repo');
  try {
    await symlink('../outside-policy.md', path.join(root, 'SECURITY.md'));
  } catch (error) {
    if (process.platform === 'win32' && (error.code === 'EPERM' || error.code === 'EACCES')) {
      t.skip('this Windows account may not create links');
      return;
    }
    throw error;
  }
  const result = await runCli(['scan', '.'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /repo\/missing-security-policy/);
});

test('an unknown format is rejected', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['scan', '.', '--format', 'xml'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /unknown format "xml"/);
});

test('the terminal report names the config file in the scan root', async (t) => {
  const root = await makeTree(t, {
    ...CLEAN_TREE,
    '.sentinelrc.json': '{"failOn": "warning"}\n',
  });
  const result = await runCli(['scan', '.'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  const lines = result.stdout.split('\n');
  const rootIndex = lines.findIndex((line) => line.includes('scan root '));
  assert.equal(lines[rootIndex + 1], `config ${path.join(root, '.sentinelrc.json')}`);
});

test('the terminal report names the config file in the current folder when scanning another folder', async (t) => {
  const cwd = await makeTree(t, {
    '.sentinelrc.json': '{"failOn": "warning"}\n',
  });
  const project = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['scan', project], cwd);
  assert.equal(result.code, EXIT_CODES.ok);
  const lines = result.stdout.split('\n');
  const rootIndex = lines.findIndex((line) => line.includes('scan root '));
  assert.equal(lines[rootIndex + 1], `config ${path.join(cwd, '.sentinelrc.json')}`);
});

test('the terminal report names an explicit --config file', async (t) => {
  const root = await makeTree(t, {
    ...CLEAN_TREE,
    'custom.json': '{"failOn": "warning"}\n',
  });
  const result = await runCli(['scan', '.', '--config', 'custom.json'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  const lines = result.stdout.split('\n');
  const rootIndex = lines.findIndex((line) => line.includes('scan root '));
  assert.equal(lines[rootIndex + 1], `config ${path.join(root, 'custom.json')}`);
});

test('the terminal report omits the config line when no config is used', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['scan', '.'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  const lines = result.stdout.split('\n');
  const rootIndex = lines.findIndex((line) => line.includes('scan root '));
  assert.equal(lines[rootIndex + 1], '');
  assert.equal(result.stdout.includes('\nconfig '), false);
});

test('a missing explicit config is a usage error', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['scan', '.', '--config', 'missing.json'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /config file not found/);
});

test('the config file can raise the failure threshold', async (t) => {
  const root = await makeTree(t, { ...DIRTY_TREE, '.sentinelrc.json': '{\n  "failOn": "critical"\n}\n' });
  assert.equal((await runCli(['scan', '.'], root)).code, EXIT_CODES.ok);
});

test('the config file can switch a rule off', async (t) => {
  const root = await makeTree(t, {
    ...DIRTY_TREE,
    '.sentinelrc.json': '{\n  "rules": { "repo/dangerous-eval": "off" }\n}\n',
  });
  const result = await runCli(['scan', '.', '--fail-on', 'warning'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.equal(result.stdout.includes('repo/dangerous-eval'), false);
});

test('the rules command lists every active rule', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['rules'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.match(result.stdout, /actions\/script-injection/);
  assert.match(result.stdout, new RegExp(`${RULE_COUNT} active rules`));
});

test('the rules command accepts a file path', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['rules', 'src/app.js'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.match(result.stdout, new RegExp(`${RULE_COUNT} active rules`));
});

test('the rules command reads the config next to a file target', async (t) => {
  const root = await makeTree(t, {
    '.sentinelrc.json': '{}',
    'sub/.sentinelrc.json': '{ "rules": { "repo/missing-security-policy": "off" } }',
    'sub/main.tf': 'resource "aws_s3_bucket" "example" {}\n',
  });
  const result = await runCli(['rules', 'sub/main.tf'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.equal(result.stdout.includes('repo/missing-security-policy'), false);
  assert.match(result.stdout, new RegExp(`${RULE_COUNT - 1} active rules`));
});

test('the rules command keeps the usage error for a path that does not exist', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['rules', 'no-such-file.tf'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /rules path not found: no-such-file\.tf/);
});

test('the rules command accepts a JSON format', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['rules', '--format', 'json'], root);
  const rules = JSON.parse(result.stdout);
  assert.equal(rules.length, RULE_COUNT);
  assert.equal(typeof rules[0].docsUrl, 'string');
});

test('rules reports unknown config keys and rule ids without changing JSON output', async (t) => {
  const root = await makeTree(t, {
    '.sentinelrc.json': JSON.stringify({ extends: 'team', rules: { 'team/typo': 'error' } }),
  });
  const result = await runCli(['rules', '--json'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.equal(JSON.parse(result.stdout).length, RULE_COUNT);
  assert.match(result.stderr, /unknown configuration key "extends"/);
  assert.match(result.stderr, /unknown rule "team\/typo"/);
});

test('rules prints configuration warnings before a plugin load error', async (t) => {
  const root = await makeTree(t, {
    '.sentinelrc.json': JSON.stringify({ extends: 'team', plugins: ['missing.mjs'] }),
  });
  const result = await runCli(['rules', '--json'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.equal(result.stdout, '');
  assert.deepEqual(result.stderr.trim().split('\n'), [
    'sentinel-lint: warning: unknown configuration key "extends" ignored',
    'sentinel-lint: plugin not found: missing.mjs',
  ]);
});

test('init writes a starter config', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['init', '.'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  const config = JSON.parse(await readFile(path.join(root, '.sentinelrc.json'), 'utf8'));
  assert.equal(config.failOn, 'warning');
  assert.deepEqual(config.rules, {});
});

test('init refuses to overwrite without --force', async (t) => {
  const root = await makeTempDir(t);
  await runCli(['init', '.'], root);
  const second = await runCli(['init', '.'], root);
  assert.equal(second.code, EXIT_CODES.usage);
  assert.match(second.stderr, /already exists/);
  const forced = await runCli(['init', '.', '--force'], root);
  assert.equal(forced.code, EXIT_CODES.ok);
});

test('init --force reports a directory at the config path as a usage error', async (t) => {
  const root = await makeTree(t, { '.sentinelrc.json/keep.txt': 'keep' });
  const result = await runCli(['init', '.', '--force'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /could not write.*\.sentinelrc\.json/);
  assert.equal(result.stdout, '');
  assert.equal(await readFile(path.join(root, '.sentinelrc.json', 'keep.txt'), 'utf8'), 'keep');
});

test('--plugin loads an extra rule module', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const plugin = `import { defineRule } from ${JSON.stringify(API_URL)};
export default defineRule({
  id: 'plugin/demo',
  title: 'Demo plugin rule',
  severity: 'warning',
  appliesTo: ['**/*.js'],
  check: () => [{ line: 1, column: 1, message: 'plugin finding' }],
});
`;
  await writeFile(path.join(root, 'plugin-rule.mjs'), plugin, 'utf8');
  const result = await runCli(['scan', '.', '--plugin', 'plugin-rule.mjs'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /plugin\/demo/);
});

test('parseArgv normalizes a full scan invocation', () => {
  const options = parseArgv(['scan', 'repo', '--format', 'json', '--fail-on', 'error', '-o', 'out.json']);
  assert.equal(options.command, 'scan');
  assert.equal(options.target, 'repo');
  assert.equal(options.format, 'json');
  assert.equal(options.failOn, 'error');
  assert.equal(options.output, 'out.json');
});

test('parseArgv defaults to the scan command', () => {
  const options = parseArgv(['src', '--json']);
  assert.equal(options.command, 'scan');
  assert.equal(options.target, 'src');
  assert.equal(options.format, 'json');
});

test('parseArgv collects repeatable globs and plugins', () => {
  const options = parseArgv(['scan', '.', '--include', '**/*.js', '--include', '**/*.ts', '--plugin', 'a.mjs']);
  assert.deepEqual(options.include, ['**/*.js', '**/*.ts']);
  assert.deepEqual(options.plugins, ['a.mjs']);
});

test('parseArgv accepts equals separated values', () => {
  const options = parseArgv(['rules', '--format=json']);
  assert.equal(options.command, 'rules');
  assert.equal(options.format, 'json');
});

test('parseArgv rejects extra positionals', () => {
  assert.throws(() => parseArgv(['scan', 'one', 'two']), UsageError);
});

test('parseArgv rejects scan only flags on other commands', () => {
  assert.throws(() => parseArgv(['init', '--include', 'x']), UsageError);
  assert.throws(() => parseArgv(['rules', '--plugin', 'x.mjs']), UsageError);
});

test('parseArgv rejects an invalid fail-on value', () => {
  assert.throws(() => parseArgv(['scan', '--fail-on', 'loud']), UsageError);
});

test('parseArgv rejects a missing option value', () => {
  assert.throws(() => parseArgv(['scan', '--format']), UsageError);
  assert.throws(() => parseArgv(['scan', '--output', '--json']), /option "--output" needs a value; write --output=--json if that is the value/);
  assert.throws(() => parseArgv(['scan', '-o', '--', 'target']), /option "--output" needs a value/);
});

test('parseArgv accepts stdout and explicit dash-prefixed output paths', () => {
  assert.equal(parseArgv(['scan', '-o', '-']).output, '-');
  assert.equal(parseArgv(['scan', '--output=--report.json']).output, '--report.json');
});

test('option values and reporter names keep their separate promises', () => {
  assert.throws(() => parseArgv(['scan', '--format', '--json']), /option "--format" needs a value/);
  assert.throws(() => formatReport('constructor', {}), /unknown reporter "constructor"/);
  const options = parseArgv(['scan', '--format=json']);
  assert.ok(formatReport(options.format, makeResult()).startsWith('{'));
});

test('a config plugin that escapes its directory is a usage error', async (t) => {
  const root = await makeTree(t, {
    'project/.sentinelrc.json': '{"plugins": ["../outside.mjs"]}\n',
    'outside.mjs': 'export default {};\n',
  });
  const result = await runCli(['scan', 'project'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /escapes the config directory/);
});

test('--plugin accepts a path outside the config directory', async (t) => {
  const root = await makeTree(t, { 'project/keep.txt': 'x\n' });
  const plugin = `import { defineRule } from ${JSON.stringify(API_URL)};
export default defineRule({
  id: 'plugin/outside',
  title: 'Outside plugin rule',
  severity: 'warning',
  appliesTo: ['**/*.txt'],
  check: () => [{ line: 1, column: 1, message: 'outside plugin finding' }],
});
`;
  await writeFile(path.join(root, 'outside-rule.mjs'), plugin, 'utf8');
  const result = await runCli(
    ['scan', 'project', '--plugin', path.join(root, 'outside-rule.mjs')],
    root,
  );
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /plugin\/outside/);
});

test('a mistyped command in front of a path is named', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['scna', '.'], root);
  assert.equal(result.code, 2);
  assert.match(result.stderr, /^sentinel-lint: unexpected extra argument "\.": "scna" is not a command, so it was read as the path/);
  const twoPaths = await runCli(['scan', 'src', 'tests'], root);
  assert.match(twoPaths.stderr, /^sentinel-lint: unexpected extra argument "tests"\n/);
});


test('action.yml names outside .github do not make a scan incomplete', async (t) => {
  const cases = [
    ['charts/app/templates/action.yaml', 'name: demo\nbroken: {{ item\n'],
    ['{{cookiecutter.slug}}/action.yml', 'name: demo\nbroken: {% if\n'],
    ['template/action.yml', 'name: demo\nbroken: {{ copier\n'],
    ['tests/fixtures/broken/action.yml', 'name: [broken\n'],
    ['game/quests/action.yml', 'name: [broken\n'],
  ];
  for (const [file, text] of cases) {
    const root = await makeTree(t, { 'SECURITY.md': '# Policy\n', [file]: text });
    const result = await runCli(['scan', '.'], root);
    assert.equal(result.code, 0, `${file}: ${result.stderr}\n${result.stdout}`);
    assert.equal(result.stdout.includes('INCOMPLETE SCAN'), false, file);
  }
});

test('root and .github action files with invalid YAML are incomplete', async (t) => {
  for (const file of ['action.yml', '.github/actions/demo/action.yaml']) {
    const root = await makeTree(t, { 'SECURITY.md': '# Policy\n', [file]: 'name: [broken\n' });
    const result = await runCli(['scan', '.'], root);
    assert.equal(result.code, 4, `${file}: ${result.stderr}\n${result.stdout}`);
    assert.match(result.stdout, /could not be read in full: not valid YAML/);
  }
});

test('a Dependabot file with invalid YAML is incomplete', async (t) => {
  const root = await makeTree(t, { 'SECURITY.md': '# Policy\n', '.github/dependabot.yml': 'updates: [\n' });
  const result = await runCli(['scan', '.'], root);
  assert.equal(result.code, 4, `${result.stderr}\n${result.stdout}`);
  assert.match(result.stdout, /\.github\/dependabot\.yml could not be read in full: not valid YAML/);
});

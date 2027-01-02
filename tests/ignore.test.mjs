import test from 'node:test';
import assert from 'node:assert/strict';
import { buildIgnoreMap, hasIgnoreMarkers } from '../src/ignore.mjs';
import { cpuNow } from './helpers.mjs';

test('ignore-next-line suppresses every rule on the next line', () => {
  const map = buildIgnoreMap('// sentinel-ignore-next-line\nconst value = eval(input);\n');
  assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), true);
  assert.equal(map.isSuppressed(2, 'repo/hardcoded-token'), true);
  assert.equal(map.isSuppressed(3, 'repo/dangerous-eval'), false);
});

test('ignore-next-line with rule ids suppresses only those rules', () => {
  const map = buildIgnoreMap('// sentinel-ignore-next-line repo/dangerous-eval\nconst value = eval(input);\n');
  assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), true);
  assert.equal(map.isSuppressed(2, 'repo/hardcoded-token'), false);
});

test('ignore-line suppresses the line it appears on', () => {
  const map = buildIgnoreMap('const value = eval(input); // sentinel-ignore-line repo/dangerous-eval\n');
  assert.equal(map.isSuppressed(1, 'repo/dangerous-eval'), true);
  assert.equal(map.isSuppressed(1, 'repo/dangerous-html-sink'), false);
});

test('ignore-file with no ids suppresses the whole file', () => {
  const map = buildIgnoreMap('// sentinel-ignore-file\nconst value = eval(input);\n');
  assert.equal(map.isFileIgnored(), true);
  assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), true);
  assert.equal(map.isSuppressed(99, 'anything/else'), true);
});

test('ignore-file with ids suppresses only those rules across the file', () => {
  const map = buildIgnoreMap('// sentinel-ignore-file repo/dangerous-eval\nconst value = eval(input);\n');
  assert.equal(map.isFileIgnored('repo/dangerous-eval'), true);
  assert.equal(map.isFileIgnored('repo/hardcoded-token'), false);
  assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), true);
  assert.equal(map.isSuppressed(2, 'repo/hardcoded-token'), false);
});

test('free text after a double dash is treated as a reason', () => {
  const map = buildIgnoreMap('// sentinel-ignore-next-line -- reviewed in SEC-12\nconst value = eval(input);\n');
  assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), true);
});

test('rule ids mentioned inside a reason do not change the target', () => {
  const map = buildIgnoreMap('// sentinel-ignore-next-line repo/dangerous-eval -- see repo/other-rule\n');
  assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), true);
  assert.equal(map.isSuppressed(2, 'repo/other-rule'), false);
});

test('several rule ids can share one marker', () => {
  const map = buildIgnoreMap('// sentinel-ignore-next-line repo/dangerous-eval, repo/dangerous-html-sink\n');
  assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), true);
  assert.equal(map.isSuppressed(2, 'repo/dangerous-html-sink'), true);
  assert.equal(map.isSuppressed(2, 'repo/hardcoded-token'), false);
});

test('two markers on the same line both apply', () => {
  const map = buildIgnoreMap(
    'x // sentinel-ignore-line repo/dangerous-eval sentinel-ignore-line repo/dangerous-html-sink\n',
  );
  assert.equal(map.isSuppressed(1, 'repo/dangerous-eval'), true);
  assert.equal(map.isSuppressed(1, 'repo/dangerous-html-sink'), true);
});

test('a marker on the last line targets the line after the file', () => {
  const map = buildIgnoreMap('const x = 1;\n// sentinel-ignore-next-line');
  assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), false);
  assert.equal(map.isSuppressed(3, 'repo/dangerous-eval'), true);
});

test('hasIgnoreMarkers detects a marker and rejects plain text', () => {
  assert.equal(hasIgnoreMarkers('// sentinel-ignore-file\n'), true);
  assert.equal(hasIgnoreMarkers('const sentinel = 1;\n'), false);
});

test('unrelated comments do not suppress anything', () => {
  const map = buildIgnoreMap('// just a note\nconst x = 1;\n');
  assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), false);
  assert.equal(map.isFileIgnored(), false);
});

test('a marker with text that names no rule suppresses nothing', () => {
  for (const text of ['dangerous-html-sink', 'because this is generated', 'Repo/Dangerous-Eval', '\u0433\u043e\u0442\u043e\u0432\u043e']) {
    const map = buildIgnoreMap(`x\neval(a); // sentinel-ignore-line ${text}\n// sentinel-ignore-file ${text} -- reason\n`);
    assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), false, text);
    assert.deepEqual(map.unreadLines, [2, 3], text);
  }
});

test('a marker ends with its comment or string', () => {
  for (const line of [
    '/* sentinel-ignore-line */ eval(a);',
    '{/* sentinel-ignore-line */}',
    '<!-- sentinel-ignore-line --> <p>text</p>',
    '{# sentinel-ignore-line #} text',
    '"//": "sentinel-ignore-line", "a": "text"',
    '# sentinel-ignore-line:',
    '# sentinel-ignore-line  \r',
  ]) {
    const map = buildIgnoreMap(`${line}\n`);
    assert.equal(map.isSuppressed(1, 'repo/dangerous-eval'), true, line);
    assert.deepEqual(map.unreadLines, [], line);
  }
});

test('rule ids in quotes are read', () => {
  const map = buildIgnoreMap('a // sentinel-ignore-line "repo/dangerous-eval", "repo/dangerous-html-sink"\nb // sentinel-ignore-line "dangerous-eval"\n');
  assert.equal(map.isSuppressed(1, 'repo/dangerous-eval'), true);
  assert.equal(map.isSuppressed(1, 'repo/dangerous-html-sink'), true);
  assert.equal(map.isSuppressed(1, 'repo/hardcoded-token'), false);
  assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), false);
  for (const text of ['{"sentinel-ignore-line": "repo/dangerous-eval"}', 'sentinel-ignore-line"repo/dangerous-eval"', '{"//": "sentinel-ignore-line repo/dangerous-eval", "a": "b"}']) {
    const line = buildIgnoreMap(`${text}\n`);
    assert.equal(line.isSuppressed(1, 'repo/dangerous-eval'), true, text);
    assert.equal(line.isSuppressed(1, 'repo/hardcoded-token'), false, text);
  }
});

test('long non-rule text after a marker is scanned quickly', () => {
  const text = '// sentinel-ignore-next-line ' + 'a'.repeat(50000) + '\n';
  const started = cpuNow();
  buildIgnoreMap(text);
  const elapsed = cpuNow() - started;
  assert.ok(elapsed < 1000, `ignore scan took ${elapsed.toFixed(0)} ms`);
});

test('a marker inside an ordinary source string hides nothing', () => {
  const cases = [
    ['a.js', 'const marker = "sentinel-ignore-next-line repo/dangerous-eval";\neval(a);\n'],
    ['a.ts', "const marker = 'sentinel-ignore-next-line repo/dangerous-eval';\neval(a);\n"],
    ['a.py', 'marker = "sentinel-ignore-next-line repo/dangerous-eval"\neval(a)\n'],
    ['a.py', "marker = 'sentinel-ignore-file repo/dangerous-eval'\neval(a)\n"],
  ];
  for (const [path, text] of cases) {
    const map = buildIgnoreMap(text, { path });
    assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), false, path);
    assert.equal(map.isFileIgnored('repo/dangerous-eval'), false, path);
    assert.deepEqual(map.stringLines, [1], path);
  }
});

test('comments and strings that may hold embedded comments still suppress', () => {
  const cases = [
    ['a.js', 'const marker = `sentinel-ignore-next-line repo/dangerous-eval`;\neval(a);\n'],
    ['a.jsx', 'const marker = <>{/* sentinel-ignore-next-line repo/dangerous-eval */}</>;\neval(a);\n'],
    ['a.py', 'marker = """sentinel-ignore-next-line repo/dangerous-eval"""\neval(a)\n'],
    ['data.json', '{"marker":"sentinel-ignore-next-line repo/dangerous-eval"}\n{}\n'],
    ['a.js', '// sentinel-ignore-next-line repo/dangerous-eval\neval(a);\n'],
    ['a.js', '/* sentinel-ignore-next-line repo/dangerous-eval */\neval(a);\n'],
    ['a.py', '# sentinel-ignore-next-line repo/dangerous-eval\neval(a)\n'],
  ];
  for (const [path, text] of cases) {
    const map = buildIgnoreMap(text, { path });
    assert.equal(map.isSuppressed(2, 'repo/dangerous-eval'), true, path);
  }
});

test('an apostrophe in an earlier comment does not make a string marker count', () => {
  const map = buildIgnoreMap(
    "// don't try this\nconst marker = 'sentinel-ignore-next-line repo/dangerous-eval';\neval(a);\n",
    { path: 'a.jsx' },
  );
  assert.equal(map.isSuppressed(3, 'repo/dangerous-eval'), false);
});

test('a quote inside a regular expression does not hide a following marker', () => {
  const map = buildIgnoreMap(
    "const pattern = /'/; // sentinel-ignore-line repo/dangerous-eval\n",
    { path: 'a.js' },
  );
  assert.equal(map.isSuppressed(1, 'repo/dangerous-eval'), true);
});

const jsxTextMarkerCases = [
  ['button text before a line comment', "return <button onClick={() => eval(html)}>Don't panic</button>; // sentinel-ignore-line repo/dangerous-eval -- it's our own text\n", 1, 'repo/dangerous-eval'],
  ['button text before a block comment', "return <button onClick={() => eval(html)}>Don't panic</button>; /* sentinel-ignore-line repo/dangerous-eval -- it's our own text */\n", 1, 'repo/dangerous-eval'],
  ['a token between apostrophes in JSX text', "return <p>Don't secret-token {/* sentinel-ignore-line repo/hardcoded-token */} it's</p>\n", 1, 'repo/hardcoded-token'],
  ['a marker between apostrophes in JSX text', "return <p>Don't {/* sentinel-ignore-line repo/dangerous-eval */} it's</p>\n", 1, 'repo/dangerous-eval'],
  ['measurement quotes in JSX text', 'return <p>6" pipe {/* sentinel-ignore-line repo/dangerous-eval */} 8" pipe</p>\n', 1, 'repo/dangerous-eval'],
  ['measurement quotes after a fraction in JSX text', 'return <td>\u00bd" {/* sentinel-ignore-line repo/dangerous-eval */} \u00be"</td>\n', 1, 'repo/dangerous-eval'],
  ['apostrophes after accented letters in JSX text', "return <p>caf\u00e9's {/* sentinel-ignore-line repo/dangerous-eval */} no\u00e9's</p>\n", 1, 'repo/dangerous-eval'],
  ['a quote after a Hindi vowel sign in JSX text', 'return <p>\u0915\u0940" {/* sentinel-ignore-line repo/dangerous-eval */} \u0915\u0940"</p>\n', 1, 'repo/dangerous-eval'],
  ['quotes between Japanese letters in JSX text', 'return <p>\u8a9e"\u5b57 {/* sentinel-ignore-line repo/dangerous-eval */} \u8a9e"\u5b57</p>\n', 1, 'repo/dangerous-eval'],
  ['a quote in an element before a marker', "<a>x</a> <b>'</b> // sentinel-ignore-line repo/dangerous-eval -- it's text\n", 1, 'repo/dangerous-eval'],
  ['a quote in a regular expression before a marker', "if (a) /'/.test(s); // sentinel-ignore-line repo/dangerous-eval -- it's text\n", 1, 'repo/dangerous-eval'],
  ['a regular expression after a block before a marker', "if (a) {} /'/.test(s); // sentinel-ignore-line repo/dangerous-eval -- it's text\n", 1, 'repo/dangerous-eval'],
  ['a next-line marker between apostrophes in JSX text', "return <p>Don't {/* sentinel-ignore-next-line repo/dangerous-eval */} it's</p>\neval(a);\n", 2, 'repo/dangerous-eval'],
];

for (const extension of ['jsx', 'tsx']) {
  for (const [name, text, line, ruleId] of jsxTextMarkerCases) {
    test(`${extension}: ${name} does not hide a real comment marker`, () => {
      const map = buildIgnoreMap(text, { path: `a.${extension}` });
      assert.equal(map.isSuppressed(line, ruleId), true);
      assert.deepEqual(map.stringLines, []);
    });
  }
}

#!/usr/bin/env node
/**
 * Semantic form proof for sentinel-lint examples.
 *
 * The program extracts finding and safe examples from docs/rules.md, writes
 * each one in equivalent forms, proves the equivalence with real format
 * parsers through form_validator.py, scans both sides and compares the target
 * rule's findings. It is a proof harness, not part of the package runtime.
 */
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, rm, writeFile, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCRATCH_REPO = path.resolve(HERE, '../repo');
const REPO = existsSync(path.join(SCRATCH_REPO, 'docs/rules.md')) ? SCRATCH_REPO : path.resolve(HERE, '..');
const { scan } = await import(pathToFileURL(path.join(REPO, 'src/engine.mjs')).href);
const VALIDATOR = path.join(HERE, 'form_validator.py');
const OUT = path.join(HERE, 'out');
const PYTHON = process.env.FORMS_PYTHON || 'python3';
const MAX_CASES = Number(process.env.FORMS_MAX_CASES || 0);

function pythonBatch(mode, requests) {
  if (requests.length === 0) return new Map();
  const input = JSON.stringify({ mode, requests });
  const stdout = execFileSync(PYTHON, [VALIDATOR], {
    input,
    encoding: 'utf8',
    maxBuffer: 128 * 1024 * 1024,
  });
  return new Map(JSON.parse(stdout).answers.map((answer) => [answer.id, answer]));
}

function sectionBlocks(markdown) {
  const starts = [...markdown.matchAll(/^## ([-a-z0-9]+\/[-a-z0-9]+)\s*$/gm)];
  const sections = [];
  for (let index = 0; index < starts.length; index += 1) {
    const end = index + 1 < starts.length ? starts[index + 1].index : markdown.length;
    sections.push({ ruleId: starts[index][1], body: markdown.slice(starts[index].index, end) });
  }
  return sections;
}

function cleanSegment(lines) {
  while (lines.length > 0 && lines[0].trim() === '') lines.shift();
  while (lines.length > 0 && lines.at(-1).trim() === '') lines.pop();
  return lines.join('\n') + '\n';
}

function extractMarked(content) {
  const marker = /^(#|\/\/)\s*(finding|safe|clean|ok|quiet)\b.*$/;
  const lines = content.split('\n');
  const marks = [];
  lines.forEach((line, index) => {
    const match = marker.exec(line);
    if (match) marks.push({ index, kind: match[2] === 'finding' ? 'finding' : 'safe' });
  });
  if (marks.length === 0) return [];
  const segments = [];
  for (let index = 0; index < marks.length; index += 1) {
    const end = index + 1 < marks.length ? marks[index + 1].index : lines.length;
    const text = cleanSegment(lines.slice(marks[index].index + 1, end));
    if (text.trim() !== '') segments.push({ kind: marks[index].kind, text });
  }
  return segments;
}

function inferFormat(ruleId, lang) {
  const category = ruleId.split('/')[0];
  if (lang === 'hcl' || category === 'terraform') return 'hcl';
  if (lang === 'dockerfile') return 'dockerfile';
  if (lang === 'dotenv') return 'dotenv';
  if (lang === 'yaml' || lang === 'yml') return 'yaml';
  if (lang === 'json') return category === 'mcp' ? 'jsonc' : 'json';
  if (lang === 'text' && ruleId.startsWith('supply-chain/pip-')) return 'pipreq';
  if (lang === 'ini' && ruleId === 'supply-chain/npmrc-strict-ssl-off') return 'npmrc';
  if (lang === 'ini') return null;
  return null;
}

function targetFile(ruleId, format) {
  const category = ruleId.split('/')[0];
  if (format === 'hcl') return 'main.tf';
  if (format === 'dockerfile') return 'Dockerfile';
  if (format === 'dotenv') return '.env';
  if (format === 'npmrc') return '.npmrc';
  if (format === 'pipreq') return 'requirements.txt';
  if (format === 'jsonc') return '.mcp.json';
  if (format === 'json') return ruleId.startsWith('supply-chain/') ? 'package.json' : 'x.json';
  if (category === 'actions') return '.github/workflows/a.yml';
  if (category === 'k8s') return 'k8s/a.yaml';
  if (category === 'container') return 'compose.yml';
  if (category === 'circleci') return '.circleci/config.yml';
  if (category === 'gitlab') return '.gitlab-ci.yml';
  return 'a.yaml';
}

function indentText(text, spaces) {
  const prefix = ' '.repeat(spaces);
  return text.split('\n').map((line) => (line === '' ? line : prefix + line)).join('\n');
}

function workflowFromSteps(steps) {
  return [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    indentText(steps, 6).replace(/\n$/, ''),
    '',
  ].join('\n');
}

function materializeAction(text) {
  const first = text.split('\n').find((line) => line.trim() !== '') ?? '';
  if (/^-\s/.test(first)) return workflowFromSteps(text);
  if (/^on\s*:/m.test(text) && /^jobs\s*:/m.test(text)) return text;
  if (/^on\s*:/m.test(text) && /^steps\s*:/m.test(text)) {
    const lines = text.split('\n');
    const at = lines.findIndex((line) => /^steps\s*:/.test(line));
    const before = lines.slice(0, at).join('\n');
    const after = lines.slice(at + 1).join('\n');
    return [
      before,
      'permissions: {}',
      'jobs:',
      '  a:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      indentText(after, 4).replace(/\n$/, ''),
      '',
    ].join('\n');
  }
  if (/^permissions\s*:/m.test(text) && !/^on\s*:/m.test(text)) {
    return `on: push\n${text}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps: []\n`;
  }
  if (/^jobs\s*:/m.test(text)) return `on: push\n${text}`;
  return text;
}

function materializeK8s(text) {
  const first = text.split('\n').find((line) => line.trim() !== '') ?? '';
  if (/^securityContext\s*:/.test(first)) {
    return `kind: Pod\nspec:\n  containers:\n    - name: app\n${indentText(text, 6)}`;
  }
  if (/^spec\s*:/.test(first)) return `kind: Pod\n${text}`;
  return text;
}

function materialize(ruleId, format, text) {
  const category = ruleId.split('/')[0];
  if (category === 'actions') return materializeAction(text);
  if (category === 'k8s') return materializeK8s(text);
  if (format === 'dockerfile' && !/^FROM\b/im.test(text)) return `FROM node:22\n${text}`;
  return text;
}

function extractCases(markdown) {
  const cases = [];
  for (const { ruleId, body } of sectionBlocks(markdown)) {
    const fences = [...body.matchAll(/^```([^\n]*)\n([\s\S]*?)^```\s*$/gm)];
    let unmarkedIndex = 0;
    for (const fence of fences) {
      const lang = fence[1].trim();
      const format = inferFormat(ruleId, lang);
      if (format === null) continue;
      const content = fence[2];
      let segments = extractMarked(content);
      if (segments.length === 0) {
        const category = ruleId.split('/')[0];
        const before = body.slice(Math.max(0, fence.index - 140), fence.index);
        let kind = /\b(?:safe|after|clean)\b[^\n]*\n\s*$/i.test(before) ? 'safe' : 'finding';
        if (/(?:#|\/\/)\s*(?:finding|safe|clean)\b/.test(content)) kind = 'mixed';
        if (category === 'mcp') {
          kind = unmarkedIndex === 0 ? 'finding' : 'safe';
          unmarkedIndex += 1;
        }
        segments = [{ kind, text: cleanSegment(content.split('\n')) }];
      }
      for (const [index, segment] of segments.entries()) {
        if (segment.text.startsWith('# sentinel-ignore-file')) continue;
        const materialized = materialize(ruleId, format, segment.text);
        cases.push({
          id: `${ruleId}#${cases.length}`,
          ruleId,
          kind: segment.kind,
          format,
          file: targetFile(ruleId, format),
          text: materialized,
          fragment: segment.text,
        });
      }
    }
  }
  return cases;
}

function simpleYamlValue(value) {
  return /^[A-Za-z0-9_./@+:-]+$/.test(value) && !/^(?:true|false|null|yes|no|on|off|y|n|~|[-+]?(?:\d|\.\d))/i.test(value);
}

function yamlQuote(value) {
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function lineCount(text) {
  return text.length === 0 ? 0 : text.split('\n').length - (text.endsWith('\n') ? 1 : 0);
}

function insertAfterLine(text, afterLine, insert) {
  const lines = text.split('\n');
  const at = Math.min(afterLine, Math.max(0, lines.length - 1));
  lines.splice(at, 0, ...insert.split('\n').filter((line) => line !== ''));
  return lines.join('\n');
}

function yamlTransforms(base) {
  const { text, maxFindingLine } = base;
  const list = [
    ['crlf', () => ({ text: text.replace(/\n/g, '\r\n'), lineMode: 'same' })],
    ['cr-only', () => ({ text: text.replace(/\n/g, '\r'), lineMode: 'same' })],
    ['bom', () => ({ text: '\ufeff' + text, lineMode: 'same' })],
    ['document-start', () => (text.startsWith('---\n') || text.startsWith('---\r\n') ? null : { text: `---\n${text}`, lineMode: { shift: 1 } })],
    ['comments-between', () => ({ text: insertAfterLine(text, maxFindingLine + 1, '# semantic form probe\n# another probe'), lineMode: 'same' })],
    ['wide-indentation', () => {
      if (/^[ \t]*.*:\s*[|>][+-]?\d*\s*(?:#.*)?$/m.test(text)) return null;
      const changed = text.split('\n').map((line) => {
        const match = /^( +)(?=\S)/.exec(line);
        return match ? '  ' + line : line;
      }).join('\n');
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['quoted-keys', () => {
      const changed = text.replace(/^([ \t]*(?:-[ \t]+)?)([A-Za-z_][A-Za-z0-9_-]*)(:)(?=[ \t]|$)/gm, (all, prefix, key, colon) => `${prefix}${yamlQuote(key)}${colon}`);
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['quoted-values', () => {
      const changed = text.replace(/^([ \t]*(?:-[ \t]+)?[A-Za-z_][A-Za-z0-9_-]*[ \t]*:[ \t]+)([A-Za-z0-9_./@+:-]+)([ \t]*)$/gm, (all, prefix, value, tail) => simpleYamlValue(value) ? `${prefix}${yamlQuote(value)}${tail}` : all);
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['single-quoted-values', () => {
      const changed = text.replace(/^([ \t]*(?:-[ \t]+)?[A-Za-z_][A-Za-z0-9_-]*[ \t]*:[ \t]+)([A-Za-z0-9_./@+:-]+)([ \t]*)$/gm, (all, prefix, value, tail) => simpleYamlValue(value) ? `${prefix}'${value}'${tail}` : all);
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['tabs-after-colon', () => {
      const changed = text.replace(/^(\s*(?:-\s+)?[A-Za-z_][A-Za-z0-9_-]*\s*:):? /gm, (all) => all);
      void changed;
      const tabbed = text.replace(/^([ \t]*(?:-[ \t]+)?[A-Za-z_][A-Za-z0-9_-]*[ \t]*): /gm, '$1:\t');
      return tabbed === text ? null : { text: tabbed, lineMode: 'same' };
    }],
    ['tab-after-dash', () => {
      const tabbed = text.replace(/^(\s*)- (?=[A-Za-z_][A-Za-z0-9_-]*\s*:)/gm, '$1-\t');
      return tabbed === text ? null : { text: tabbed, lineMode: 'same' };
    }],
    ['compose-merge-key', () => {
      if (!text.startsWith('services:')) return null;
      const lines = text.split('\n');
      const serviceLines = [];
      lines.forEach((line, index) => {
        if (/^  [A-Za-z0-9_-]+:\s*$/.test(line)) serviceLines.push(index);
      });
      const assignments = new Map();
      for (const serviceLine of serviceLines) {
        const end = serviceLines.find((other) => other > serviceLine) ?? lines.length;
        for (let index = serviceLine + 1; index < end; index += 1) {
          const match = /^    ([A-Za-z_][A-Za-z0-9_-]*): ([^#'\n]+?)\s*$/.exec(lines[index]);
          if (!match) continue;
          const key = `${match[1]}: ${match[2]}`;
          if (!assignments.has(key)) assignments.set(key, []);
          assignments.get(key).push({ serviceLine, index, key: match[1], value: match[2] });
        }
      }
      for (const [shared, places] of assignments.entries()) {
        const services = new Set(places.map((place) => place.serviceLine));
        if (places.length < 2 || services.size !== places.length) continue;
        const changed = lines.slice();
        for (const place of [...places].sort((a, b) => b.index - a.index)) changed.splice(place.index, 1);
        for (const place of [...places].sort((a, b) => b.serviceLine - a.serviceLine)) changed.splice(place.serviceLine + 1, 0, '    <<: *probe-shared');
        const at = changed.findIndex((line) => line === 'services:');
        if (at < 0) return null;
        changed.splice(at, 0, 'x-probe-shared: &probe-shared', `  ${shared}`, '');
        return { text: changed.join('\n'), lineMode: 'unknown' };
      }
      return null;
    }],
    ['flow-step', () => {
      const lines = text.split('\n');
      for (let index = 0; index < lines.length; index += 1) {
        const match = /^(\s*)- ([A-Za-z_][A-Za-z0-9_-]*): ([^#'\"{[\n]+?)\s*$/.exec(lines[index]);
        if (!match) continue;
        const next = lines[index + 1] ?? '';
        const indent = match[1].length;
        if (/^\s*$/.test(next) || new RegExp(`^\\s{0,${indent}}\\S`).test(next)) {
          lines[index] = `${match[1]}- {${match[2]}: ${yamlQuote(match[3])}}`;
          return { text: lines.join('\n'), lineMode: 'same' };
        }
      }
      return null;
    }],
    ['anchor-on-value', () => {
      const match = /^([ \t]*(?:-[ \t]+)?[A-Za-z_][A-Za-z0-9_-]*[ \t]*:[ \t]+)([A-Za-z0-9_./@+:-]{3,})([ \t]*)$/m.exec(text);
      if (!match || !simpleYamlValue(match[2])) return null;
      const at = match.index + match[1].length;
      return { text: `${text.slice(0, at)}&probe ${text.slice(at)}`, lineMode: 'same' };
    }],
    ['run-block-literal', () => {
      const lines = text.split('\n');
      for (let index = 0; index < lines.length; index += 1) {
        const match = /^([ \t]*)(-[ \t]+)?run:[ \t]+(\S(?:.*\S)?)[ \t]*$/.exec(lines[index]);
        if (!match || match[3].includes(' #') || match[3].startsWith('${{') || /^[|>&*!%@`\[\]{},#?]/.test(match[3])) continue;
        lines.splice(index, 1, `${match[1]}${match[2] ?? ''}run: |-`, `${match[1]}${match[2] ? '    ' : '  '}${match[3]}`);
        return { text: lines.join('\n'), lineMode: 'unknown' };
      }
      return null;
    }],
    ['run-block-folded', () => {
      const lines = text.split('\n');
      for (let index = 0; index < lines.length; index += 1) {
        const match = /^([ \t]*)(-[ \t]+)?run:[ \t]+(\S(?:.*\S)?)[ \t]*$/.exec(lines[index]);
        if (!match || match[3].includes(' #') || match[3].startsWith('${{') || /^[|>&*!%@`\[\]{},#?]/.test(match[3])) continue;
        lines.splice(index, 1, `${match[1]}${match[2] ?? ''}run: >-`, `${match[1]}${match[2] ? '    ' : '  '}${match[3]}`);
        return { text: lines.join('\n'), lineMode: 'unknown' };
      }
      return null;
    }],
    ['anchor-alias-duplicate', () => {
      const occurrences = new Map();
      const pattern = /^(\s*(?:-\s+)?[A-Za-z_][A-Za-z0-9_-]*\s*:\s+)([A-Za-z0-9_./@+:-]{3,})(\s*)$/gm;
      for (const match of text.matchAll(pattern)) {
        if (!simpleYamlValue(match[2])) continue;
        if (!occurrences.has(match[2])) occurrences.set(match[2], []);
        occurrences.get(match[2]).push({ index: match.index, length: match[0].length, prefix: match[1], value: match[2], tail: match[3] });
      }
      for (const places of occurrences.values()) {
        if (places.length < 2) continue;
        let offset = 0;
        let changed = text;
        const first = places[0];
        const second = places[1];
        const insertAnchor = first.index + first.prefix.length + offset;
        changed = `${changed.slice(0, insertAnchor)}&probe ${changed.slice(insertAnchor)}`;
        offset += 7;
        const valueAt = second.index + second.prefix.length + offset;
        changed = `${changed.slice(0, valueAt)}*probe${changed.slice(valueAt + second.value.length)}`;
        return { text: changed, lineMode: 'same' };
      }
      return null;
    }],
  ];
  return list;
}

function terraformTransforms({ text }) {
  return [
    ['crlf', () => (/<<-?[A-Za-z_]/.test(text) ? null : { text: text.replace(/\n/g, '\r\n'), lineMode: 'same' })],
    ['tight-spacing', () => {
      const changed = text.replace(/^(\s*[A-Za-z_][A-Za-z0-9_]*)\s+=\s+/gm, '$1=');
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['wide-alignment', () => {
      const changed = text.replace(/^(\s*[A-Za-z_][A-Za-z0-9_]*) = /gm, '$1        = ');
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['hash-comment', () => ({ text: text.replace(/^(\s*[^\s#][^\n]*)$/m, '$1 # semantic probe'), lineMode: 'same' })],
    ['slash-comment', () => ({ text: `// semantic probe\n${text}`, lineMode: { shift: 1 } })],
    ['block-comment', () => ({ text: `/* semantic probe */\n${text}`, lineMode: { shift: 1 } })],
    ['one-line-inner-block', () => {
      const changed = text.replace(/^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*\{\s*\n(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\n]+?)\s*\n\s*\}/m, '$1$2 { $4 = $5 }');
      return changed === text ? null : { text: changed, lineMode: 'unknown' };
    }],
    ['one-line-resource', () => {
      const match = /^resource\s+("?[A-Za-z0-9_]+"?)\s+("?[A-Za-z0-9_]+"?)\s*\{\s*\n\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\n]+?)\s*\n\}\s*$/m.exec(text);
      if (!match) return null;
      return { text: `resource ${match[1]} ${match[2]} { ${match[3]} = ${match[4]} }\n`, lineMode: 'one' };
    }],
    ['attribute-order', () => {
      const lines = text.split('\n');
      for (let index = 0; index + 1 < lines.length; index += 1) {
        const left = /^(\s*)[A-Za-z_][A-Za-z0-9_]*\s*=/.exec(lines[index]);
        const right = /^(\s*)[A-Za-z_][A-Za-z0-9_]*\s*=/.exec(lines[index + 1]);
        if (left && right && left[1] === right[1]) {
          [lines[index], lines[index + 1]] = [lines[index + 1], lines[index]];
          return { text: lines.join('\n'), lineMode: 'unknown' };
        }
      }
      return null;
    }],
    ['quoted-boolean', () => {
      const changed = text.replace(/=\s*(true|false)(\s*(?:#|\/\/|$))/gm, '="$1"$2');
      return changed === text ? null : { text: changed, lineMode: 'same', boolStrings: true };
    }],
  ];
}

function dockerTransforms({ text }) {
  const continuation = (escape) => {
    const lines = text.split('\n');
    for (let index = 0; index < lines.length; index += 1) {
      const match = /^(\s*)(RUN|COPY|ADD|FROM|USER)\s+(.+?)\s*$/.exec(lines[index]);
      if (!match) continue;
      const words = match[3].split(' ');
      if (words.length < 2) continue;
      const tail = words.slice(-2).join(' ');
      const head = match[3].slice(0, match[3].length - tail.length);
      lines.splice(index, 1, `${match[1]}${match[2]} ${head}${escape}`, `${match[1]}# continuation probe`, `${match[1]}${tail}`);
      return { text: lines.join('\n'), lineMode: 'unknown' };
    }
    return null;
  };
  return [
    ['lowercase-instructions', () => {
      const changed = text.replace(/^(\s*)([A-Z]+)(?=\s|$)/gm, (all, prefix, name) => prefix + name.toLowerCase());
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['continuation-with-comment', () => continuation('\\')],
    ['escape-directive-backtick', () => {
      const made = continuation('`');
      if (made === null) return null;
      return { text: `# escape=\`\n${made.text}`, lineMode: 'unknown' };
    }],
    ['crlf', () => ({ text: text.replace(/\n/g, '\r\n'), lineMode: 'same' })],
    ['bom', () => ({ text: '\ufeff' + text, lineMode: 'same' })],
    ['run-heredoc', () => {
      const lines = text.split('\n');
      for (let index = 0; index < lines.length; index += 1) {
        const match = /^(\s*)RUN\s+(\S.*)$/.exec(lines[index]);
        if (!match || match[2].includes('\n')) continue;
        lines.splice(index, 1, `${match[1]}RUN <<EOF`, match[2], 'EOF');
        return { text: lines.join('\n'), lineMode: 'unknown' };
      }
      return null;
    }],
  ];
}

function pipreqTransforms({ text }) {
  const optionLine = /^(\s*)(--[a-z-]+)([= ])(\S.*)$/im;
  return [
    ['wide-option-spacing', () => {
      const changed = text.replace(/^(\s*)(--[a-z-]+) (\S.*)$/im, '$1$2   $3');
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['equals-form', () => {
      const match = /^(\s*)(--[a-z-]+) ([^\s#][^#\n]*?)\s*$/im.exec(text);
      if (!match) return null;
      const at = match.index;
      const line = `${match[1]}${match[2]}=${match[3]}`;
      return { text: `${text.slice(0, at)}${line}${text.slice(at + match[0].length)}`, lineMode: 'same' };
    }],
    ['double-quotes', () => {
      const changed = text.replace(/^(\s*--[a-z-]+[= ])([A-Za-z0-9_./:@+-]+)(\s*)$/im, '$1"$2"$3');
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['single-quotes', () => {
      const changed = text.replace(/^(\s*--[a-z-]+[= ])([A-Za-z0-9_./:@+-]+)(\s*)$/im, "$1'$2'$3");
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['line-comment', () => ({ text: `# semantic probe\n${text}`, lineMode: { shift: 1 } })],
    ['trailing-comment', () => {
      const match = /^(\s*--[^\n#\n]+?)(\s*)$/im.exec(text);
      if (!match) return null;
      const at = match.index;
      return { text: `${text.slice(0, at)}${match[1]}  # semantic probe${text.slice(at + match[0].length)}`, lineMode: 'same' };
    }],
    ['line-continuation', () => {
      const lines = text.split('\n');
      for (let index = 0; index < lines.length; index += 1) {
        const match = /^(\s*--[a-z-]+) (\S.*)$/.exec(lines[index]);
        if (!match) continue;
        lines.splice(index, 1, `${match[1]} \\`, `  ${match[2]}`);
        return { text: lines.join('\n'), lineMode: 'unknown' };
      }
      return null;
    }],
    ['crlf', () => ({ text: text.replace(/\n/g, '\r\n'), lineMode: 'same' })],
  ];
}

function npmrcTransforms({ text }) {
  return [
    ['spaces-around-equals', () => {
      const changed = text.replace(/^(\s*[A-Za-z_@][A-Za-z0-9_:@./-]*)\s*=\s*/gm, '$1  =  ');
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['double-quotes', () => {
      const changed = text.replace(/^(\s*[A-Za-z_@][A-Za-z0-9_:@./-]*\s*=\s*)([A-Za-z0-9_./:@+-]+)(\s*)$/gm, '$1"$2"$3');
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['single-quotes', () => {
      const changed = text.replace(/^(\s*[A-Za-z_@][A-Za-z0-9_:@./-]*\s*=\s*)([A-Za-z0-9_./:@+-]+)(\s*)$/gm, "$1'$2'$3");
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['assignment-order', () => {
      const lines = text.split('\n');
      const indexes = [];
      lines.forEach((line, index) => {
        if (/^\s*[A-Za-z_@][A-Za-z0-9_:@./-]*\s*=/.test(line)) indexes.push(index);
      });
      if (indexes.length < 2) return null;
      const values = indexes.map((index) => lines[index]).reverse();
      indexes.forEach((lineIndex, at) => { lines[lineIndex] = values[at]; });
      return { text: lines.join('\n'), lineMode: 'unknown' };
    }],
    ['semicolon-comment', () => ({ text: `; semantic probe\n${text}`, lineMode: { shift: 1 } })],
    ['crlf', () => ({ text: text.replace(/\n/g, '\r\n'), lineMode: 'same' })],
  ];
}

function dotenvTransforms({ text }) {
  const assignments = () => {
    const lines = text.split('\n');
    const indexes = [];
    lines.forEach((line, index) => {
      if (/^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/.test(line)) indexes.push(index);
    });
    return { lines, indexes };
  };
  return [
    ['spaces-around-equals', () => {
      const changed = text.replace(/^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*)\s*=\s*/gm, '$1  =  ');
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['export-prefix', () => {
      const changed = text.replace(/^(\s*)(?!export\s)([A-Za-z_][A-Za-z0-9_]*\s*=)/gm, '$1export $2');
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['double-quotes', () => {
      const changed = text.replace(/^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*)([A-Za-z0-9_./:@+-]+)(\s*)$/gm, '$1"$2"$3');
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['single-quotes', () => {
      const changed = text.replace(/^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*)([A-Za-z0-9_./:@+-]+)(\s*)$/gm, "$1'$2'$3");
      return changed === text ? null : { text: changed, lineMode: 'same' };
    }],
    ['assignment-order', () => {
      const { lines, indexes } = assignments();
      if (indexes.length < 2) return null;
      const values = indexes.map((index) => lines[index]).reverse();
      indexes.forEach((lineIndex, at) => { lines[lineIndex] = values[at]; });
      return { text: lines.join('\n'), lineMode: 'unknown' };
    }],
    ['crlf', () => ({ text: text.replace(/\n/g, '\r\n'), lineMode: 'same' })],
    ['comments-between', () => ({ text: `# semantic probe\n${text}`, lineMode: { shift: 1 } })],
  ];
}

function reverseJson(value) {
  if (Array.isArray(value)) return value.map(reverseJson);
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).reverse().map((key) => [key, reverseJson(value[key])]));
  }
  return value;
}

function jsonTransforms({ text, format }) {
  const list = [
    ['compact', () => {
      try {
        return { text: JSON.stringify(JSON.parse(text)) + '\n', lineMode: 'one' };
      } catch { return null; }
    }],
    ['key-order', () => {
      try {
        return { text: JSON.stringify(reverseJson(JSON.parse(text)), null, 2) + '\n', lineMode: 'unknown' };
      } catch { return null; }
    }],
    ['crlf', () => ({ text: text.replace(/\n/g, '\r\n'), lineMode: 'same' })],
    ['bom', () => ({ text: '\ufeff' + text, lineMode: 'same' })],
    ['unicode-escape', () => {
      const match = /"([A-Za-z])/.exec(text);
      if (!match) return null;
      const hex = match[1].charCodeAt(0).toString(16).padStart(4, '0');
      const at = match.index + 1;
      return { text: `${text.slice(0, at)}\\u${hex}${text.slice(at + 1)}`, lineMode: 'same' };
    }],
  ];
  if (format === 'jsonc') {
    list.push(
      ['line-comment', () => {
        const lines = text.split('\n');
        lines.splice(Math.max(1, lines.length - 2), 0, '// semantic probe');
        return { text: lines.join('\n'), lineMode: 'unknown' };
      }],
      ['block-comment', () => ({ text: `/* semantic probe */\n${text}`, lineMode: { shift: 1 } })],
      ['trailing-comma', () => {
        const match = /(\n\s*[}\]])\s*$/.exec(text);
        if (!match) return null;
        const at = text.lastIndexOf(match[1]);
        return { text: `${text.slice(0, at)},${text.slice(at)}`, lineMode: 'same' };
      }],
    );
  }
  return list;
}

function transformsFor(caseInfo, baseline) {
  const maxFindingLine = Math.max(0, ...baseline.findings.filter((finding) => finding.ruleId === caseInfo.ruleId).map((finding) => finding.line ?? 0));
  const context = { text: caseInfo.text, maxFindingLine, format: caseInfo.format };
  if (caseInfo.format === 'yaml') return yamlTransforms(context);
  if (caseInfo.format === 'hcl') return terraformTransforms(context);
  if (caseInfo.format === 'dockerfile') return dockerTransforms(context);
  if (caseInfo.format === 'dotenv') return dotenvTransforms(context);
  if (caseInfo.format === 'npmrc') return npmrcTransforms(context);
  if (caseInfo.format === 'pipreq') return pipreqTransforms(context);
  if (caseInfo.format === 'json' || caseInfo.format === 'jsonc') return jsonTransforms(context);
  return [];
}

async function scanOne(file, text) {
  await mkdir(OUT, { recursive: true });
  const root = path.join(OUT, 'scan-root');
  await rm(root, { recursive: true, force: true });
  await mkdir(path.join(root, path.dirname(file)), { recursive: true });
  await writeFile(path.join(root, file), text);
  await writeFile(path.join(root, 'SECURITY.md'), '# security\n');
  return scan({ root });
}

function targetFindings(result, ruleId) {
  return result.findings.filter((finding) => finding.ruleId === ruleId)
    .map((finding) => ({ ruleId: finding.ruleId, severity: finding.severity, line: finding.line, column: finding.column, message: finding.message }))
    .sort((a, b) => (a.line - b.line) || (a.column - b.column) || a.message.localeCompare(b.message));
}

function shape(findings) {
  return findings.map((finding) => `${finding.ruleId}|${finding.severity}`).sort();
}

function expectedLines(findings, lineMode) {
  if (lineMode === 'same') return findings.map((finding) => finding.line).sort((a, b) => a - b);
  if (lineMode === 'one') return findings.map(() => 1).sort((a, b) => a - b);
  if (lineMode && typeof lineMode === 'object' && typeof lineMode.shift === 'number') {
    return findings.map((finding) => finding.line + lineMode.shift).sort((a, b) => a - b);
  }
  return null;
}

function compareResults(caseInfo, baseFindings, variantFindings, lineMode) {
  const leftShape = shape(baseFindings);
  const rightShape = shape(variantFindings);
  if (leftShape.length !== rightShape.length) {
    return { kind: baseFindings.length > variantFindings.length ? 'finding-quiet' : 'wrong-count', base: leftShape, variant: rightShape };
  }
  if (leftShape.some((entry, index) => entry !== rightShape[index])) {
    return { kind: 'wrong-level-or-rule', base: leftShape, variant: rightShape };
  }
  const wanted = expectedLines(baseFindings, lineMode);
  if (wanted !== null) {
    const actual = variantFindings.map((finding) => finding.line).sort((a, b) => a - b);
    if (wanted.length !== actual.length || wanted.some((line, index) => line !== actual[index])) {
      return { kind: 'wrong-place', wanted, actual };
    }
  }
  return { kind: 'same', linesChecked: wanted !== null };
}

async function main() {
  const started = Date.now();
  await rm(OUT, { recursive: true, force: true });
  await mkdir(OUT, { recursive: true });
  const markdown = await readFile(path.join(REPO, 'docs/rules.md'), 'utf8');
  let cases = extractCases(markdown).filter((caseInfo) => caseInfo.format !== 'json' || caseInfo.ruleId.startsWith('supply-chain/') || caseInfo.ruleId.startsWith('mcp/'));
  if (MAX_CASES > 0) cases = cases.slice(0, MAX_CASES);
  const records = [];
  const transformRequests = [];
  const generated = [];

  for (const caseInfo of cases) {
    const originalResult = await scanOne(caseInfo.file, caseInfo.text);
    const baseFindings = targetFindings(originalResult, caseInfo.ruleId);
    caseInfo.baseFindings = baseFindings;
    caseInfo.originalFindingCount = baseFindings.length;
    const transforms = transformsFor(caseInfo, { findings: baseFindings });
    for (const [name, make] of transforms) {
      let made = null;
      try { made = make(); } catch (error) { made = { error: error.message }; }
      if (made === null) continue;
      generated.push({ id: `${caseInfo.id}|${name}`, caseInfo, name, ...made });
    }
    if (caseInfo.format === 'yaml') {
      for (const op of ['yaml-flow-json', 'yaml-reverse-keys']) {
        transformRequests.push({ id: `${caseInfo.id}|${op}`, op, text: caseInfo.text, caseInfo });
      }
    }
  }

  const transformed = pythonBatch('transform', transformRequests);
  for (const request of transformRequests) {
    const answer = transformed.get(request.id);
    if (!answer?.ok) {
      generated.push({ id: request.id, caseInfo: request.caseInfo, name: request.op, generationError: answer?.error ?? 'no answer' });
    } else {
      generated.push({
        id: request.id,
        caseInfo: request.caseInfo,
        name: request.op,
        text: answer.text,
        lineMode: request.op === 'yaml-flow-json' ? 'one' : 'unknown',
      });
    }
  }

  const validationRequests = generated.filter((entry) => entry.text !== undefined).map((entry) => ({
    id: entry.id,
    format: entry.caseInfo.format,
    ruleId: entry.caseInfo.ruleId,
    original: entry.caseInfo.text,
    variant: entry.text,
    boolStrings: entry.boolStrings === true,
  }));
  const validations = pythonBatch('validate', validationRequests);

  for (const entry of generated) {
    const validation = entry.text === undefined ? null : validations.get(entry.id);
    const record = {
      id: entry.id,
      ruleId: entry.caseInfo.ruleId,
      exampleKind: entry.caseInfo.kind,
      format: entry.caseInfo.format,
      file: entry.caseInfo.file,
      transform: entry.name,
      originalFindings: entry.caseInfo.baseFindings,
      originalFindingCount: entry.caseInfo.originalFindingCount,
      generated: entry.text !== undefined,
      generationError: entry.generationError,
      proven: validation?.ok === true && validation.same === true,
      validationError: validation?.error,
      validationSame: validation?.same,
    };
    if ((record.proven || process.env.FORMS_ASSUME_VALID === '1') && entry.text !== undefined) {
      record.assumedUnproven = record.proven !== true;
      const variantResult = await scanOne(entry.caseInfo.file, entry.text);
      const variantFindings = targetFindings(variantResult, entry.caseInfo.ruleId);
      record.variantFindings = variantFindings;
      record.comparison = compareResults(entry.caseInfo, entry.caseInfo.baseFindings, variantFindings, entry.lineMode ?? 'same');
      record.variantText = entry.text;
      record.originalText = entry.caseInfo.text;
    }
    records.push(record);
  }

  const summary = {
    durationMs: Date.now() - started,
    cases: cases.length,
    findingsExamples: cases.filter((caseInfo) => caseInfo.kind === 'finding').length,
    safeExamples: cases.filter((caseInfo) => caseInfo.kind === 'safe').length,
    mixedExamples: cases.filter((caseInfo) => caseInfo.kind === 'mixed').length,
    originalsWithTargetFinding: cases.filter((caseInfo) => caseInfo.kind === 'finding' && caseInfo.originalFindingCount > 0).length,
    originalsWithoutTargetFinding: cases.filter((caseInfo) => caseInfo.kind === 'finding' && caseInfo.originalFindingCount === 0).length,
    generatedPairs: records.filter((record) => record.generated).length,
    provenPairs: records.filter((record) => record.proven).length,
    unprovenPairs: records.filter((record) => record.generated && !record.proven).length,
    generationFailures: records.filter((record) => !record.generated).length,
    differences: records.filter((record) => record.comparison && record.comparison.kind !== 'same').length,
    byFormat: {},
    byTransform: {},
    differencesByKind: {},
  };
  for (const record of records) {
    const format = summary.byFormat[record.format] ??= { cases: 0, generated: 0, proven: 0, differences: 0 };
    format.generated += record.generated ? 1 : 0;
    format.proven += record.proven ? 1 : 0;
    format.differences += record.comparison && record.comparison.kind !== 'same' ? 1 : 0;
    const transform = summary.byTransform[record.transform] ??= { generated: 0, proven: 0, differences: 0 };
    transform.generated += record.generated ? 1 : 0;
    transform.proven += record.proven ? 1 : 0;
    transform.differences += record.comparison && record.comparison.kind !== 'same' ? 1 : 0;
    if (record.comparison && record.comparison.kind !== 'same') {
      summary.differencesByKind[record.comparison.kind] = (summary.differencesByKind[record.comparison.kind] ?? 0) + 1;
    }
  }
  for (const caseInfo of cases) summary.byFormat[caseInfo.format] && (summary.byFormat[caseInfo.format].cases += 1);

  const output = { summary, records: records.map(({ originalText, variantText, ...record }) => ({ ...record, originalText, variantText })) };
  await writeFile(path.join(OUT, 'forms-results.json'), JSON.stringify(output, null, 2));
  console.log(JSON.stringify(summary, null, 2));
  console.log(path.join(OUT, 'forms-results.json'));
}

main().catch((error) => {
  console.error(error.stack || error);
  process.exitCode = 1;
});

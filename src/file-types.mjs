/**
 * File type names and matching for user configured type mappings.
 *
 * The built in rules keep their own file matchers. A configured mapping only
 * adds a kind to a file; it never removes the kind the file already had.
 */

import { matchesAnyGlob } from './globs.mjs';

export const FILE_TYPE_KINDS = Object.freeze([
  'workflow',
  'compose',
  'dockerfile',
  'kubernetes',
  'terraform',
  'python',
  'shell',
  'mcp',
]);

const KIND_SET = new Set(FILE_TYPE_KINDS);

export const MCP_NAMES = new Set(['mcp.json', '.mcp.json', 'claude_desktop_config.json', 'mcp-config.json', 'mcp_servers.json']);

/** Extensions that make a lower case dockerfile.* name source code, not a Dockerfile. */
const SOURCE_CODE_EXTENSIONS = new Set([
  '.py', '.pyi', '.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx',
  '.go', '.rb', '.rs', '.java', '.kt', '.php', '.cs', '.sh',
]);

const SHELL_EXTENSIONS = new Set(['.sh', '.bash', '.zsh', '.ksh', '.ash', '.fish']);
const WORKFLOW_GLOBS = Object.freeze(['.github/workflows/*.yml', '.github/workflows/*.yaml']);
const KUBERNETES_GLOBS = Object.freeze(['k8s', 'manifests', 'deploy', 'charts'].flatMap((directory) => [
  `**/${directory}/**/*.yaml`,
  `**/${directory}/**/*.yml`,
]));

const TYPE_PROBE_PATHS = Object.freeze({
  workflow: '.github/workflows/probe.yml',
  compose: 'compose.yaml',
  dockerfile: 'Dockerfile',
  kubernetes: 'k8s/probe.yaml',
  terraform: 'probe.tf',
  python: 'probe.py',
  shell: 'probe.sh',
  mcp: 'mcp.json',
});

export function isFileTypeKind(kind) {
  return KIND_SET.has(kind);
}

function normalizePath(filePath) {
  return String(filePath ?? '').replace(/\\/g, '/').replace(/^\.\//, '');
}

function extensionOf(name) {
  const dot = name.lastIndexOf('.');
  return dot === -1 ? '' : name.slice(dot);
}

/**
 * True for Dockerfile, Dockerfile.prod, Web.Dockerfile and any name ending in
 * .dockerfile. This is the same name contract the walker and container rules
 * have always used.
 */
export function isDockerfileName(name) {
  const text = String(name ?? '');
  const lower = text.toLowerCase();
  if (lower === 'dockerfile' || lower.endsWith('.dockerfile')) return true;
  if (!lower.startsWith('dockerfile.') || lower.endsWith('.md')) return false;
  if (!text.startsWith('dockerfile.')) return true;
  return !SOURCE_CODE_EXTENSIONS.has(text.slice(text.lastIndexOf('.')));
}

/** True for compose YAML files such as compose.yml or docker-compose.yaml. */
export function isComposeName(name) {
  const lower = String(name ?? '').toLowerCase();
  return lower.includes('compose') && (lower.endsWith('.yml') || lower.endsWith('.yaml'));
}

/** True for a repository workflow path, not an action metadata file. */
export function isWorkflowPath(filePath) {
  return matchesAnyGlob(normalizePath(filePath), WORKFLOW_GLOBS);
}

/**
 * Workflow and Dependabot files, and action files where a template or test
 * file is unlikely: at the scan root or below .github. GitHub also reads
 * actions in other folders; they are left out on purpose.
 */
export function isGithubYamlPath(filePath) {
  const normalized = normalizePath(filePath);
  if (isWorkflowPath(normalized)) return true;
  if (normalized === '.github/dependabot.yml' || normalized === '.github/dependabot.yaml') return true;
  const name = normalized.slice(normalized.lastIndexOf('/') + 1);
  return (name === 'action.yml' || name === 'action.yaml')
    && (normalized === name || normalized.startsWith('.github/'));
}

/** True for the text shape that names an MCP manifest in a renamed JSON file. */
export function textHasMcpServers(text) {
  const source = String(text ?? '');
  let matched = source.includes('"mcpServers"');
  if (!matched && source.includes('\\u')) {
    const decoded = source.replace(/\\u([0-9a-fA-F]{4})/g, (_match, hex) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
    matched = decoded.includes('"mcpServers"');
  }
  return matched;
}

/**
 * The kinds a file has without a configured mapping. This is descriptive
 * metadata for plugins and for files copied through a symbolic link. Rule
 * matching still uses the rule's own matcher first, so this list never takes
 * coverage away and cannot add it by itself.
 */
export function naturalFileTypes(file) {
  const normalized = normalizePath(file?.path ?? file?.name ?? '');
  const name = String(file?.name ?? normalized.slice(normalized.lastIndexOf('/') + 1));
  const lowerName = name.toLowerCase();
  const extension = extensionOf(name);
  const kinds = new Set();

  if (isWorkflowPath(normalized)) kinds.add('workflow');
  if (isComposeName(name)) kinds.add('compose');
  if (isDockerfileName(name)) kinds.add('dockerfile');
  if (matchesAnyGlob(normalized, KUBERNETES_GLOBS)) kinds.add('kubernetes');
  if (extension === '.tf') kinds.add('terraform');
  if (extension === '.py') kinds.add('python');
  if (SHELL_EXTENSIONS.has(extension)) kinds.add('shell');
  if (MCP_NAMES.has(lowerName) || (lowerName.endsWith('.json') && textHasMcpServers(file?.text))) kinds.add('mcp');

  return FILE_TYPE_KINDS.filter((kind) => kinds.has(kind));
}

/**
 * First template opening that is not a GitHub `${{ ... }}` expression.
 * Returns -1 when there is none.
 */
export function templateMarkupOffset(text) {
  const match = /(^|[^$])\{\{/.exec(String(text ?? ''));
  return match === null ? -1 : match.index + match[1].length;
}

/** Canonical, deduplicated kinds from matching entries. */
export function kindsOfFileTypeMatches(matches) {
  const kinds = new Set(matches.map((entry) => entry.kind));
  return FILE_TYPE_KINDS.filter((kind) => kinds.has(kind));
}

/** Natural and configured kinds of one file, in canonical order. */
export function fileTypesForFile(file, mappedKinds = []) {
  const kinds = new Set([...naturalFileTypes(file), ...mappedKinds]);
  return FILE_TYPE_KINDS.filter((kind) => kinds.has(kind));
}

/** True when a rule's own globs cover the canonical example of this kind. */
export function ruleCoversFileType(rule, kind) {
  const probe = TYPE_PROBE_PATHS[kind];
  return probe !== undefined && Array.isArray(rule?.appliesTo) && rule.appliesTo.length > 0 && matchesAnyGlob(probe, rule.appliesTo);
}

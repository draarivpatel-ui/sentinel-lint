/**
 * Files whose content decides what a CI job, a container or an agent does.
 *
 * The walker reads them first and refuses to call a scan complete when one of
 * them could not be read. The list follows the matchers of the built in rules.
 */

import { isDockerfileName, MCP_NAMES } from './file-types.mjs';

export { MCP_NAMES } from './file-types.mjs';

const AGENT_NAMES = new Set(['.cursorrules', 'claude.md', 'agents.md', 'skill.md', 't3.json']);

/**
 * True for Dockerfile, Dockerfile.prod, Web.Dockerfile and any name ending in
 * .dockerfile, or for a file the user mapped to the dockerfile kind.
 * Not a Dockerfile: a name that starts with dockerfile. in any
 * case and ends in .md, or one that starts with exactly lower case dockerfile.
 * and ends in a source code extension, such as dockerfile.py or
 * dockerfile.test.ts. Dockerfile.go and Dockerfile.py keep the capital D, so
 * they stay Dockerfiles.
 */
export function isDockerfile(file) {
  if (Array.isArray(file?.fileTypes) && file.fileTypes.includes('dockerfile')) return true;
  return isDockerfileName(file?.name);
}

/**
 * @param {string} filePath Repository relative path with forward slashes.
 * @param {string[]} [mappedTypes] Configured file types for the same path.
 * @returns {'actions' | 'agent' | 'container' | 'compose' | 'mcp' | 'package' | 'kubernetes' | 'circleci' | 'gitlab' | 'terraform' | 'python' | 'shell' | null}
 */
export function securitySurface(filePath, mappedTypes = []) {
  const originalPath = String(filePath);
  const originalName = originalPath.split('/').pop();
  const normalized = String(filePath).toLowerCase();
  const name = normalized.slice(normalized.lastIndexOf('/') + 1);
  const yaml = name.endsWith('.yml') || name.endsWith('.yaml');
  if (yaml && (name === 'action.yml' || name === 'action.yaml' || /(?:^|\/)\.github\//.test(normalized))) return 'actions';
  if (AGENT_NAMES.has(name) || normalized === '.github/copilot-instructions.md') return 'agent';
  if (isDockerfile({ name: String(filePath).split('/').pop() })) return 'container';
  if (yaml && name.includes('compose')) return 'compose';
  if (MCP_NAMES.has(name)) return 'mcp';
  if (name === 'package.json' || name === '.npmrc') return 'package';
  if (yaml && /(?:^|\/)(?:k8s|manifests|deploy|charts)\//.test(normalized)) return 'kubernetes';
  if (/(?:^|\/)\.circleci\/config\.ya?ml$/.test(normalized)) return 'circleci';
  if (originalName === '.gitlab-ci.yml' || /(?:^|\/)\.gitlab\/ci\/[^/]*\.yml$/.test(originalPath)) return 'gitlab';
  if (originalName.endsWith('.tf')) return 'terraform';

  const mapped = new Set(mappedTypes);
  if (mapped.has('workflow')) return 'actions';
  if (mapped.has('dockerfile')) return 'container';
  if (mapped.has('compose')) return 'compose';
  if (mapped.has('mcp')) return 'mcp';
  if (mapped.has('kubernetes')) return 'kubernetes';
  if (mapped.has('terraform')) return 'terraform';
  if (mapped.has('python')) return 'python';
  if (mapped.has('shell')) return 'shell';
  return null;
}

import { defineRule } from '../rule-api.mjs';
import { reportFindingLimit } from './helpers.mjs';

const DOCS = 'docs/rules.md#';

const MAX_FINDINGS_PER_FILE = 100;
const ACCESS_BLOCK = 'aws_s3_bucket_public_access_block';
const METADATA_BLOCK = Symbol('metadata_options');
const IMDS_RESOURCES = new Set(['aws_instance', 'aws_launch_template']);

const PUBLIC_ACL_VALUES = [
  'public-read',
  'public-read-write',
  'website',
];

// The parts of a line that matter here, read from left to right. Strings and
// comments come as one piece, so nothing inside them counts as code.
const TOKEN_RE = new RegExp([
  /resource\s+"(?<resource>[^"]*)"\s+"[^"]*"\s*\{/,
  /(?<![\w.-])(?<block>metadata_options)\s*\{/,
  /(?<![\w.-])(?<name>acl|block_public_acls|http_tokens)\s*=(?!=)\s*(?:"(?<text>[^"]*)"|(?<word>\w+))/,
  /"(?:\\.|[^"\\])*"?/,
  /<<-?(?<heredoc>[\w-]+)/,
  /(?<comment>\/\*)/,
  /(?:#|\/\/).*/,
  /(?<brace>[{}])/,
].map((part) => part.source).join('|'), 'g');

/** The tracked assignments, each with its enclosing block and parent block. */
function readAssignments(lines) {
  const found = [];
  const blocks = [];
  let heredoc = null;
  let inComment = false;

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (heredoc !== null) {
      if (line.trim() === heredoc) heredoc = null;
      continue;
    }

    TOKEN_RE.lastIndex = 0;
    for (;;) {
      if (inComment) {
        const end = line.indexOf('*/', TOKEN_RE.lastIndex);
        if (end === -1) break;
        inComment = false;
        TOKEN_RE.lastIndex = end + 2;
      }
      const match = TOKEN_RE.exec(line);
      if (match === null) break;
      const { resource, block, name, text, word, brace, comment } = match.groups;
      if (resource !== undefined) blocks.push(resource);
      else if (block !== undefined) blocks.push(METADATA_BLOCK);
      else if (brace === '{') blocks.push(null);
      else if (brace === '}') blocks.pop();
      else if (comment !== undefined) inComment = true;
      else if (match.groups.heredoc !== undefined) heredoc = match.groups.heredoc;
      else if (name !== undefined) {
        found.push({
          name,
          text,
          word,
          resource: blocks.at(-1),
          parent: blocks.at(-2),
          line: index + 1,
          column: match.index + 1,
        });
      }
    }
  }
  return found;
}

const publicBucketAcl = defineRule({
  id: 'terraform/public-bucket-acl',
  title: 'S3 bucket allows a public ACL',
  category: 'terraform',
  severity: 'critical',
  cwe: 'CWE-732',
  docsUrl: DOCS + 'terraformpublic-bucket-acl',
  rationale:
    'Public S3 bucket ACLs can expose stored objects to unauthorized users. Public access can lead to unintended disclosure of sensitive data.',
  fix:
    'Remove the public ACL and use private bucket access. Enable S3 Block Public Access settings and grant access only through explicitly authorized policies.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { name, text, word, resource, line, column } of readAssignments(ctx.lines)) {
      let message;
      if (name === 'acl' && PUBLIC_ACL_VALUES.includes(text)) {
        message = `S3 bucket ACL "${text}" grants public access. Remove the public ACL and keep the bucket private.`;
      } else if (name === 'block_public_acls' && word === 'false' && resource === ACCESS_BLOCK) {
        message = 'S3 public access block disables blocking public ACLs. Set block_public_acls to true.';
      } else {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({ line, column, message });
    }
    return findings;
  },
});

const imdsV1Allowed = defineRule({
  id: 'terraform/imds-v1-allowed',
  title: 'EC2 instance or launch template allows IMDSv1',
  category: 'terraform',
  severity: 'error',
  cwe: 'CWE-918',
  docsUrl: DOCS + 'terraformimds-v1-allowed',
  rationale:
    'Setting http_tokens to "optional" in metadata_options keeps AWS Instance Metadata Service v1 (IMDSv1) enabled. An SSRF vulnerability on the instance can query IMDSv1 without a session token to steal temporary IAM credentials.',
  fix:
    'Set http_tokens = "required" inside metadata_options to enforce IMDSv2 session tokens.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { name, text, resource, parent, line, column } of readAssignments(ctx.lines)) {
      if (name !== 'http_tokens' || text !== 'optional') continue;
      if (resource !== METADATA_BLOCK || !IMDS_RESOURCES.has(parent)) continue;
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        line,
        column,
        message: `${parent} sets http_tokens = "optional" in metadata_options, allowing IMDSv1. Set http_tokens to "required" to enforce IMDSv2.`,
      });
    }
    return findings;
  },
});

export const terraformRules = Object.freeze([publicBucketAcl, imdsV1Allowed]);

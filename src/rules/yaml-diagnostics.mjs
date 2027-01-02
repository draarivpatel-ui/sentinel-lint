/**
 * Coordination for YAML files read by more than one built in rule.
 * The key is the scan's file list, so independent scans and direct reader
 * calls never suppress one another.
 */

const claims = new WeakMap();

/**
 * Claim the one YAML diagnostic of this kind for this file in this scan.
 * Returns false when another reader already reported one of the same kind, or
 * when the context cannot report a diagnostic at all.
 * @param {object} ctx Rule context.
 * @param {string} [kind] Diagnostic family, so template markup cannot hide a syntax error.
 * @returns {boolean}
 */
export function claimYamlDiagnostic(ctx, kind = 'syntax') {
  if (typeof ctx.diagnostic !== 'function') return false;
  const scan = ctx.files;
  if ((typeof scan !== 'object' && typeof scan !== 'function') || scan === null) return true;
  let paths = claims.get(scan);
  if (paths === undefined) {
    paths = new Set();
    claims.set(scan, paths);
  }
  const key = `${kind}|${String(ctx.path)}`;
  if (paths.has(key)) return false;
  paths.add(key);
  return true;
}

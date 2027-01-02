import { plural } from '../text.mjs';

/**
 * Human sentence for files that were not read because of maxFileSize.
 * @param {number} count
 * @returns {string}
 */
export function sizeLimitMessage(count) {
  return `${count} ${plural(count, 'file')} over the size limit (maxFileSize) not read. Use exclude to skip ${count === 1 ? 'it' : 'them'}, or raise maxFileSize.`;
}

/** Count and sentence, or null when nothing was skipped for size. */
export function sizeLimitNotice(result) {
  const count = result.stats?.tooLargeSkipped ?? 0;
  return count === 0 ? null : { count, message: sizeLimitMessage(count) };
}

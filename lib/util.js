'use strict'
const { createHash } = require('node:crypto')
const LIMIT = 16 * 1024 * 1024
const MAX_FILES = 2000
// The longest path Linux can open. A longer one can only come from a broken or hostile patch.
const MAX_PATH = 4096
function hash(value) {
  return createHash('sha256').update(value).digest('hex')
}
function clean(value) {
  return String(value).replace(
    /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g,
    (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'),
  )
}
function scrub(text) {
  return clean(text)
    .replace(/(https?:\/\/)[^/\s@]+@/gi, '$1[hidden]@')
    .replace(/\b(?:gh[pousr]_|github_pat_|sk-|xox[baprs]-|npm_)[A-Za-z0-9_-]{8,}/g, '[hidden]')
    .replace(/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g, '[hidden]')
    .replace(
      /((?:token|password|secret|api[_-]?key|authorization|bearer)[\s"':=]+)(?:Bearer\s+)?[^,\s"]+/gi,
      '$1[hidden]',
    )
}
function bounded(size) {
  if (size > LIMIT) throw new Error('Diff exceeds 16 MiB. Split this review into smaller changes.')
}
module.exports = { LIMIT, MAX_FILES, MAX_PATH, clean, scrub, hash, bounded }

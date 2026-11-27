/**
 * `@sdid/shared`'s barrel re-exports `mock-biometrics.js`, which imports
 * `node:crypto` for `createHash('sha256')` — real, legitimate usage there
 * (it's a Node-run dev/test helper), but unresolvable under Metro/Hermes,
 * which breaks the whole import graph even for code that never calls that
 * export. This is NOT a general node:crypto polyfill; it implements only
 * the one function actually reachable (`createHash('sha256').update().digest()`)
 * via @noble/hashes. See ../metro.config.js for where this gets substituted
 * in, and README.md's "Metro and .js extensions" section for why.
 */
const { sha256 } = require('@noble/hashes/sha2.js');

function createHash(algorithm) {
  if (algorithm !== 'sha256') {
    throw new Error(`node:crypto shim: unsupported digest "${algorithm}"`);
  }
  const chunks = [];
  const hash = {
    update(data) {
      chunks.push(typeof data === 'string' ? Buffer.from(data, 'utf8') : data);
      return hash;
    },
    digest() {
      const input = Buffer.concat(chunks);
      return Buffer.from(sha256(input));
    },
  };
  return hash;
}

module.exports = { createHash };

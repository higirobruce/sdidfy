// Two things this config does, both documented in README.md's "Metro and
// .js extensions" section:
//
// 1. A resolver override for the `.js`-extension remap Metro doesn't do
//    (TypeScript's NodeNext `.js` -> `.ts`/`.tsx`), plus redirecting
//    `node:crypto` to metro/node-crypto-shim.js — `@sdid/shared`'s barrel
//    re-exports a file that imports it, and Hermes has no `node:crypto`.
// 2. Excluding `src/core/testing/**` (dev/test doubles) from release
//    bundles.
const path = require('node:path');
const { getDefaultConfig } = require('expo/metro-config');

const projectRoot = __dirname;
const config = getDefaultConfig(projectRoot);

const NODE_CRYPTO_SHIM = path.resolve(projectRoot, 'metro/node-crypto-shim.js');

const defaultResolveRequest = config.resolver.resolveRequest;
config.resolver.resolveRequest = (context, moduleName, platform) => {
  if (moduleName === 'node:crypto') {
    return { type: 'sourceFile', filePath: NODE_CRYPTO_SHIM };
  }
  const remapped = moduleName.startsWith('.') ? moduleName.replace(/\.js$/, '') : moduleName;
  if (defaultResolveRequest) {
    return defaultResolveRequest(context, remapped, platform);
  }
  return context.resolveRequest(context, remapped, platform);
};

config.resolver.blockList = [/src[\\/]core[\\/]testing[\\/].*/];

module.exports = config;

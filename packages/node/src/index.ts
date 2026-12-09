/**
 * `@warrenbrowse/sdk-node`: the Node entry for the Warren VPN SDK.
 *
 * Re-exports the isomorphic control plane (`@warrenbrowse/sdk-core`) and adds the
 * Node-only datapath: the in-process proxy mode (`ProxyTunnel`, napi engine
 * binding) and the system-VPN mode (`WarrendClient`, warrend daemon IPC).
 */
export * from '@warrenbrowse/sdk-core';
export * from './warrend/index.js';
export * from './proxy/tunnel.js';
export { defaultTokenStorePath, fileTokenPersistence } from './token-store.js';
export { defaultAnchorStorePath, fileAnchorStore } from './anchor-store.js';
export { fileGenerationStore } from './generation-store.js';
export {
  type FileV3MarkStoreOptions,
  V3_MARKS_HEALED_WARNING,
  WarrenV3MarkStoreError,
  defaultV3MarkStorePath,
  fileV3MarkStore,
  v3MarkFileName,
} from './v3-mark-store.js';
export {
  defaultDeviceIdentityPath,
  fileDeviceIdentityPersistence,
  nodeDevicePlatform,
} from './device-store.js';

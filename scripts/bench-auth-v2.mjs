#!/usr/bin/env node
// What authentication /v2 adds to a client: one composite login signature per
// session, and once per account the registration, whose SLH-DSA anchor key
// generation dominates. Reads the built core package, so run `pnpm build`
// first, then `node scripts/bench-auth-v2.mjs`. A synthetic seed, no network.

import { performance } from 'node:perf_hooks';
import {
  AUDIENCE_API,
  AccountKeys,
  SDK_CLIENT_LABEL,
  randomNonceHex,
  signLogin,
} from '../packages/core/dist/index.js';

const SEED = new Uint8Array(32).fill(0x42);

function login(keys) {
  return signLogin(keys, {
    kind: 'account',
    subject: keys.address(),
    audience: AUDIENCE_API,
    timestamp: 1_800_000_000,
    nonceHex: randomNonceHex(),
    client: SDK_CLIENT_LABEL,
  });
}

function median(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

function measure(label, runs, run) {
  run();
  const samples = [];
  for (let i = 0; i < runs; i++) {
    const start = performance.now();
    run();
    samples.push(performance.now() - start);
  }
  console.log(`${label}: median ${median(samples).toFixed(1)} ms over ${runs} runs`);
}

const warm = AccountKeys.fromWalletSeed(SEED);
warm.loginPublicKey();
measure('one login signature, key expanded', 50, () => login(warm));
measure('a fresh client: derive the login key and sign one login', 20, () => {
  const keys = AccountKeys.fromWalletSeed(SEED);
  login(keys);
  keys.dispose();
});
measure('the registration, anchor key generation included', 5, () => {
  const keys = AccountKeys.fromWalletSeed(SEED);
  keys.registration();
  keys.dispose();
});
warm.dispose();

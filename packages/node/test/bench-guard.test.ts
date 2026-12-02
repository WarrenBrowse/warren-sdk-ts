import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const { refuseBenchBinding } = require('../native/warren-napi/bench-guard.cjs') as {
  refuseBenchBinding<T>(binding: T): T;
};

describe('the native addon loader', () => {
  it('hands a product addon through', () => {
    const product = { bindingAbi: () => 2 };
    expect(refuseBenchBinding(product)).toBe(product);
  });

  it('refuses a bench build of the addon, naming it', () => {
    const bench = {
      bindingAbi: () => 2,
      benchBuild: () => 'warren-napi 0.0.0 (BENCH, not for release: https://bench.example)',
    };
    expect(() => refuseBenchBinding(bench)).toThrow(/bench build .*BENCH, not for release/);
  });
});

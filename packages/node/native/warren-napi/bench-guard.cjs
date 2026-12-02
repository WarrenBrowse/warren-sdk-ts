'use strict';

// A bench build of the addon (`--features bench`) is pointed at an isolated
// test fleet and exports benchBuild(); the package never loads one, whatever
// put it where the loader looks. A bench harness requires it by its path.
function refuseBenchBinding(binding) {
  if (typeof binding.benchBuild === 'function') {
    throw new Error(
      `@warrenbrowse/sdk-node: the native addon is a bench build (${binding.benchBuild()}), which the package never loads`,
    );
  }
  return binding;
}

module.exports = { refuseBenchBinding };

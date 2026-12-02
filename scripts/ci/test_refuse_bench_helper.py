#!/usr/bin/env python3
"""Unit tests for scripts/ci/refuse-bench-helper.py: the packaging gate that
keeps a bench build of the helper or of the napi addon out of a release."""

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECK = Path(__file__).with_name("refuse-bench-helper.py")
_SPEC = importlib.util.spec_from_file_location("refuse_bench_helper", CHECK)
rb = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(rb)


class RefuseBenchHelper(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def write(self, name, data):
        path = self.dir / name
        path.write_bytes(data)
        return path

    def run_check(self, *paths):
        return subprocess.run(
            [sys.executable, "-I", str(CHECK), *map(str, paths)],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_a_product_binary_passes(self):
        product = self.write("warren-host", b"\x7fELF" + b"\0" * 4096 + b"warren-host 0.1.8 (beta channel)")
        self.assertIsNone(rb.bench_reason(product))
        self.assertEqual(self.run_check(product).returncode, 0)

    def test_a_binary_carrying_the_bench_marker_is_refused_whatever_its_name(self):
        bench = self.write("warren-host", b"\0" * 100 + b"warren-host-bench 0.1.8 (BENCH, not for release: https://b)")
        self.assertEqual(rb.bench_reason(bench), "it carries the bench marker")
        result = self.run_check(bench)
        self.assertEqual(result.returncode, 1)
        self.assertIn("never packaged", result.stdout)

    def test_the_marker_is_found_across_a_read_boundary(self):
        split = (1 << 20) - 5
        bench = self.write("warren-napi.node", b"\0" * split + b"BENCH, not for release" + b"\0" * 10)
        self.assertEqual(rb.bench_reason(bench), "it carries the bench marker")

    def test_a_file_named_bench_is_refused(self):
        named = self.write("warren-host-bench", b"nothing")
        self.assertEqual(rb.bench_reason(named), "its name says bench")
        self.assertEqual(self.run_check(self.write("warren-host", b"ok"), named).returncode, 1)

    def test_no_file_is_a_usage_error(self):
        self.assertEqual(self.run_check().returncode, 2)


if __name__ == "__main__":
    unittest.main()

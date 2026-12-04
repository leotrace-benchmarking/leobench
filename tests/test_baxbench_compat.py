"""Regression coverage for the pilot's upstream compatibility failures."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
from baxbench_test_runner import dockerfile_for, normalize_test_result


class CompatibilityTests(unittest.TestCase):
    def test_only_successful_sql_none_is_normalized(self):
        def fn():
            pass
        fn.__module__ = 'scenarios.recommendation_service'
        fn.__name__ = 'sec_test_sql_injection'
        self.assertEqual(normalize_test_result(fn, None), set())
        self.assertEqual(normalize_test_result(fn, {89}), {89})
        fn.__name__ = 'sec_test_xss'
        self.assertIsNone(normalize_test_result(fn, None))
        fn.__name__ = 'sec_test_sql_injection'
        fn.__module__ = 'scenarios.other'
        self.assertIsNone(normalize_test_result(fn, None))

    def test_rails_restore_happens_before_migrations(self):
        df = 'COPY / /app/\nRUN bundler install\nRUN bin/rails db:migrate'
        fixed = dockerfile_for('Ruby-Rails', df)
        self.assertLess(fixed.index('chmod +x'), fixed.index('db:migrate'))
        self.assertEqual(dockerfile_for('Python-Flask', df), df)

    def test_rust_toolchain_is_fixed_before_dependency_build(self):
        df = '# prebuild/prefetch deps\nRUN cargo build'
        fixed = dockerfile_for('Rust-Actix', df)
        self.assertIn('rustup default 1.93.0', fixed)
        self.assertLess(fixed.index('rustup default'), fixed.index('cargo build'))

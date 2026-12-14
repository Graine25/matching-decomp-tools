"""Regression checks for progress's single-writer batch dispatch.

  python -I -m unittest discover -s tools -p test_progress.py
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import progress


class ProgressTests(unittest.TestCase):
    def test_batches_preserve_options_results_and_hacks(self):
        with tempfile.TemporaryDirectory() as folder:
            first, second, empty = [Path(folder) / name for name in ('a.cpp', 'b.cpp', 'empty.cpp')]
            first.write_text('//! 0x10 a\n//! 0x20 b cc=other flags=-O2_--arm\n//! 0x30 c\n')
            second.write_text('//! 0x40 d\n')
            empty.write_text('// no functions\n')
            calls = []

            def batch(jobs, cc, flags):
                calls.append((jobs, cc, flags))
                return [([('match', 0, 0, int(where, 16)) for where, _ in items],
                         ['test-hack'] if cc else []) for _, items in jobs]

            with patch.object(progress.match, 'check_parallel', side_effect=batch), \
                 patch.object(progress.match, 'check_many', side_effect=AssertionError('worker cache access')):
                result = progress.check_files([str(first), str(second), str(empty)])
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0], ([(first, [('0x10', 'a'), ('0x30', 'c')]),
                                       (second, [('0x40', 'd')])], None, None))
            self.assertEqual(calls[1], ([(first, [('0x20', 'b')])], 'other', '-O2 --arm'))
            self.assertEqual(result, [
                [('0x10', 'a', ['match', 0, 0, 16], []),
                 ('0x30', 'c', ['match', 0, 0, 48], []),
                 ('0x20', 'b', ['match', 0, 0, 32], ['test-hack'])],
                [('0x40', 'd', ['match', 0, 0, 64], [])], []])

    def test_empty_batch(self):
        with patch.object(progress.match, 'check_parallel') as batch:
            self.assertEqual(progress.check_files([]), [])
            batch.assert_not_called()


if __name__ == '__main__':
    unittest.main()

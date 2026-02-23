import tempfile
import unittest
from pathlib import Path

from scanner.targets import load_targets


class LoadTargetsTests(unittest.TestCase):
    def test_load_targets_filters_comments_blanks_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target_file = Path(tmpdir) / "targets.txt"
            target_file.write_text(
                """
                192.0.2.1
                # ignored comment
                example.com

                192.0.2.1
                localhost
                """
            )

            targets = load_targets(target_file.as_posix())

            self.assertEqual(targets, ["192.0.2.1", "example.com", "localhost"])

    def test_load_targets_handles_missing_file(self) -> None:
        with self.assertRaises(FileNotFoundError):
            load_targets("/nonexistent/targets.txt")

    def test_load_targets_with_none_returns_empty_list(self) -> None:
        self.assertEqual(load_targets(None), [])


if __name__ == "__main__":
    unittest.main()

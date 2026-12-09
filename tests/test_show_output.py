"""Direct report exports preserve summaries and never replace existing files."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import tunnelscope
from tunnelscope_core.markdown import render_report_markdown


class ShowOutputTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "report.json"
        self.report = json.loads((ROOT / "examples/receiver-v06.json").read_text(encoding="utf-8"))
        self.report["sanitization"] = {"timestamps": "shifted; reviewed İstanbul"}
        self.source.write_text(json.dumps(self.report), encoding="utf-8")
        self.original = self.source.read_bytes()

    def run_show(self, output_format, output=None, expected_code=0):
        arguments = ["tunnelscope", "show", str(self.source), "--format", output_format]
        if output is not None:
            arguments.extend(["--output", str(output)])
        stdout, stderr = StringIO(), StringIO()
        with patch.object(sys, "argv", arguments), redirect_stdout(stdout), redirect_stderr(stderr):
            if expected_code:
                with self.assertRaises(SystemExit) as stopped:
                    tunnelscope.main()
                self.assertEqual(stopped.exception.code, expected_code)
            else:
                tunnelscope.main()
        self.assertEqual(self.source.read_bytes(), self.original)
        return stdout.getvalue(), stderr.getvalue()

    def test_saved_bytes_match_legacy_stdout_including_metadata_and_newlines(self):
        expected_text = "Sanitized report: sanitization metadata present; timestamps: shifted; reviewed İstanbul.\n"
        expected_text += "".join(f"{label}: {value}\n" for label, value in tunnelscope.version_details(self.report))
        expected_text += tunnelscope.format_report(self.report) + "\n"
        for output_format, expected in (("text", expected_text), ("markdown", render_report_markdown(self.report))):
            with self.subTest(format=output_format):
                self.assertEqual(self.run_show(output_format), (expected, ""))
                target = self.root / f"summary.{output_format}"
                self.assertEqual(self.run_show(output_format, target), (f"Wrote {target}\n", ""))
                self.assertEqual(target.read_bytes(), expected.encode("utf-8"))

    def test_default_format_saves_text(self):
        target = self.root / "summary.txt"
        with patch.object(sys, "argv", ["tunnelscope", "show", str(self.source), "--output", str(target)]), \
                redirect_stdout(StringIO()):
            tunnelscope.main()
        self.assertEqual(target.read_bytes().decode("utf-8"), self.run_show("text")[0])

    def test_existing_file_and_input_alias_are_preserved(self):
        target = self.root / "existing.md"
        target.write_bytes(b"keep this")
        for output_format in ("text", "markdown"):
            with self.subTest(format=output_format):
                stdout, error = self.run_show(output_format, target, 1)
                self.assertEqual(stdout, "")
                self.assertIn("refusing to overwrite", error)
                self.assertEqual(target.read_bytes(), b"keep this")
                _, error = self.run_show(output_format, self.source.parent / "." / self.source.name, 1)
                self.assertIn("must differ", error)

    def test_hardlink_to_input_is_preserved(self):
        alias = self.root / "alias.md"
        try:
            os.link(self.source, alias)
        except OSError as error:
            self.skipTest(f"hardlinks unavailable: {error}")
        for output_format in ("text", "markdown"):
            _, error = self.run_show(output_format, alias, 1)
            self.assertIn("must differ", error)
        self.assertEqual(alias.read_bytes(), self.original)

    def test_symlinks_to_input_and_missing_file_are_preserved(self):
        alias, dangling = self.root / "alias.md", self.root / "dangling.md"
        missing = self.root / "must-not-be-created.txt"
        try:
            alias.symlink_to(self.source)
            dangling.symlink_to(missing)
        except OSError as error:
            self.skipTest(f"symlinks unavailable: {error}")
        for output_format in ("text", "markdown"):
            _, error = self.run_show(output_format, alias, 1)
            self.assertIn("must differ", error)
            _, error = self.run_show(output_format, dangling, 1)
            self.assertIn("refusing to overwrite", error)
        self.assertTrue(dangling.is_symlink())
        self.assertFalse(missing.exists())

    def test_invalid_json_or_nonobject_does_not_create_output(self):
        for content in (b"not JSON", b"[]"):
            self.source.write_bytes(content)
            self.original = content
            for output_format in ("text", "markdown"):
                target = self.root / "invalid.txt"
                stdout, error = self.run_show(output_format, target, 1)
                self.assertEqual(stdout, "")
                self.assertIn("Error:", error)
                self.assertFalse(target.exists())

    def test_renderer_failure_does_not_create_output(self):
        for output_format, renderer in (("text", "tunnelscope.format_report"),
                                         ("markdown", "tunnelscope_core.markdown.render_report_markdown")):
            target = self.root / "invalid.txt"
            with patch(renderer, side_effect=ValueError("invalid report evidence")):
                stdout, error = self.run_show(output_format, target, 1)
            self.assertEqual(stdout, "")
            self.assertIn("invalid report evidence", error)
            self.assertFalse(target.exists())

    def test_unavailable_destination_fails_before_reading_report(self):
        for output_format in ("text", "markdown"):
            for target in (self.root, self.root / "missing" / "report.txt"):
                with patch.object(tunnelscope, "read_report") as read:
                    stdout, error = self.run_show(output_format, target, 1)
                read.assert_not_called()
                self.assertEqual(stdout, "")
                self.assertIn("output", error)
        self.assertFalse((self.root / "missing").exists())

    def test_file_created_during_rendering_is_preserved(self):
        for output_format, renderer in (("text", "tunnelscope.format_report"),
                                         ("markdown", "tunnelscope_core.markdown.render_report_markdown")):
            target = self.root / f"raced.{output_format}"

            def create_competing_file(report):
                target.write_bytes(b"another process")
                return "rendered summary\n"

            with patch(renderer, side_effect=create_competing_file):
                stdout, error = self.run_show(output_format, target, 1)
            self.assertEqual(stdout, "")
            self.assertIn("Error:", error)
            self.assertEqual(target.read_bytes(), b"another process")


if __name__ == "__main__":
    unittest.main()

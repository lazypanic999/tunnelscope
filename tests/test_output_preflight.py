"""Invalid output destinations must fail before opening a receiver or probing."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tunnelscope


class OutputPreflightTests(unittest.TestCase):
    def test_diagnose_saves_both_formats_to_new_destinations(self):
        example = Path(__file__).resolve().parents[1] / "examples/diagnosis-v06.json"
        report = json.loads(example.read_text(encoding="utf-8"))
        for custom_html in (False, True):
            with self.subTest(custom_html=custom_html), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                output = root / "diagnosis.json"
                html = root / ("custom.html" if custom_html else "diagnosis.html")
                arguments = ["tunnelscope", "diagnose", "127.0.0.1", "--min", "1200",
                             "--max", "1400", "--output", str(output)]
                if custom_html:
                    arguments.extend(["--html", str(html)])
                with patch.object(sys, "argv", arguments), \
                        patch.object(tunnelscope, "diagnose", return_value=report), \
                        redirect_stdout(StringIO()) as stdout:
                    tunnelscope.main()
                self.assertEqual(json.loads(output.read_text(encoding="utf-8")), report)
                self.assertIn("Size search evidence", html.read_text(encoding="utf-8"))
                self.assertIn(f"Wrote {output} and {html}", stdout.getvalue())

    def test_diagnose_preserves_files_created_after_preflight(self):
        for destination in ("diagnosis.json", "diagnosis.html"):
            with self.subTest(destination=destination), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                json_path, html_path = root / "diagnosis.json", root / "diagnosis.html"
                competing = root / destination

                def render_with_competing_file(report):
                    competing.write_bytes(b"created by another process")
                    return "<html>diagnosis</html>"

                with patch.object(sys, "argv", ["tunnelscope", "diagnose", "127.0.0.1",
                                               "--min", "1200", "--max", "1400",
                                               "--output", str(json_path)]), \
                        patch.object(tunnelscope, "diagnose", return_value={"schema_version": 1}), \
                        patch("tunnelscope_view.render_report_html", side_effect=render_with_competing_file), \
                        redirect_stderr(StringIO()), redirect_stdout(StringIO()) as stdout, \
                        self.assertRaises(SystemExit) as stopped:
                    tunnelscope.main()
                self.assertEqual(stopped.exception.code, 1)
                self.assertEqual(competing.read_bytes(), b"created by another process")
                self.assertNotIn("Wrote", stdout.getvalue())
                if competing == json_path:
                    self.assertFalse(html_path.exists())
                else:
                    self.assertEqual(json.loads(json_path.read_text(encoding="utf-8")), {"schema_version": 1})

    def test_correlate_preserves_html_created_after_preflight(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sender, receiver = root / "sender.json", root / "receiver.json"
            sender.write_text('{"schema_version":1,"kind":"probe","results":[]}', encoding="utf-8")
            receiver.write_text('{"schema_version":1,"kind":"receiver_observations","observations":[]}',
                                encoding="utf-8")
            original = sender.read_bytes(), receiver.read_bytes()
            output, html = root / "joined.json", root / "joined.html"

            def render_with_competing_file(report):
                html.write_bytes(b"created by another process")
                return "<html>joined</html>"

            with patch.object(sys, "argv", ["tunnelscope", "correlate", str(sender), str(receiver),
                                           "--output", str(output), "--html", str(html)]), \
                    patch.object(tunnelscope, "correlate_reports", return_value={"schema_version": 1}), \
                    patch("tunnelscope_view.render_report_html", side_effect=render_with_competing_file), \
                    redirect_stderr(StringIO()), redirect_stdout(StringIO()), \
                    self.assertRaises(SystemExit) as stopped:
                tunnelscope.main()
            self.assertEqual(stopped.exception.code, 1)
            self.assertEqual(html.read_bytes(), b"created by another process")
            self.assertFalse(output.exists())
            self.assertEqual((sender.read_bytes(), receiver.read_bytes()), original)

    def test_correlate_rejects_existing_html_and_dangling_symlink_before_reading(self):
        for symlink in (False, True):
            with self.subTest(symlink=symlink), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                html, output, missing = root / "joined.html", root / "joined.json", root / "missing"
                if symlink:
                    try:
                        html.symlink_to(missing)
                    except OSError as error:
                        self.skipTest(f"symlinks unavailable: {error}")
                else:
                    html.write_bytes(b"keep this HTML")
                with patch.object(sys, "argv", ["tunnelscope", "correlate", str(root / "sender.json"),
                                               str(root / "receiver.json"), "--output", str(output),
                                               "--html", str(html)]), \
                        patch.object(tunnelscope, "read_report") as read, \
                        redirect_stderr(StringIO()) as errors, redirect_stdout(StringIO()), \
                        self.assertRaises(SystemExit) as stopped:
                    tunnelscope.main()
                self.assertEqual(stopped.exception.code, 1)
                self.assertIn("refusing to overwrite", errors.getvalue())
                read.assert_not_called()
                self.assertFalse(output.exists())
                self.assertFalse(missing.exists())
                if symlink:
                    self.assertTrue(html.is_symlink())
                else:
                    self.assertEqual(html.read_bytes(), b"keep this HTML")

    def test_diagnose_rejects_dangling_symlinks_before_network(self):
        for extension in ("json", "html"):
            with self.subTest(extension=extension), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                missing = root / "must-not-be-created"
                linked = root / f"diagnosis.{extension}"
                try:
                    linked.symlink_to(missing)
                except OSError as error:
                    self.skipTest(f"symlinks unavailable: {error}")
                with patch.object(sys, "argv", ["tunnelscope", "diagnose", "127.0.0.1",
                                               "--min", "1200", "--max", "1400",
                                               "--output", str(root / "diagnosis.json")]), \
                        patch.object(tunnelscope, "diagnose") as run, \
                        redirect_stderr(StringIO()) as errors, redirect_stdout(StringIO()), \
                        self.assertRaises(SystemExit) as stopped:
                    tunnelscope.main()
                self.assertEqual(stopped.exception.code, 1)
                self.assertIn("refusing to overwrite", errors.getvalue())
                run.assert_not_called()
                self.assertTrue(linked.is_symlink())
                self.assertFalse(missing.exists())

    def test_sanitize_does_not_overwrite_files_created_after_preflight(self):
        for with_html in (False, True):
            with self.subTest(html=with_html), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "probe.json"
                original = '{"schema_version":1,"kind":"probe","results":[]}'
                source.write_text(original, encoding="utf-8")
                destination = root / "shared"
                destination.mkdir()
                raced = destination / ("probe.html" if with_html else "probe.json")
                sanitize = tunnelscope.sanitize_reports

                def create_competing_file(*args, **kwargs):
                    result = sanitize(*args, **kwargs)
                    raced.write_text("created by another process", encoding="utf-8")
                    return result

                arguments = ["tunnelscope", "sanitize", str(source), "--output-dir", str(destination)]
                if with_html:
                    arguments.append("--html")
                with patch.object(sys, "argv", arguments), \
                        patch.object(tunnelscope, "sanitize_reports", side_effect=create_competing_file), \
                        redirect_stderr(StringIO()), redirect_stdout(StringIO()), \
                        self.assertRaises(SystemExit) as stopped:
                    tunnelscope.main()
                self.assertEqual(stopped.exception.code, 1)
                self.assertEqual(raced.read_text(encoding="utf-8"), "created by another process")
                self.assertEqual(source.read_text(encoding="utf-8"), original)

    def test_bad_destinations_fail_before_network_operations(self):
        commands = (
            (["receive"], "receive"),
            (["probe", "127.0.0.1"], "probe"),
            (["search", "127.0.0.1", "--min", "1200", "--max", "1300"], "probe"),
            (["compare-fragmentation", "127.0.0.1"], "compare_fragmentation"),
            (["diagnose", "127.0.0.1", "--min", "1200", "--max", "1300"], "diagnose"),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for arguments, operation in commands:
                for target in (root / "missing" / "report.json", root / "directory.json"):
                    if target.name == "directory.json":
                        target.mkdir(exist_ok=True)
                    with self.subTest(command=arguments[0], target=target.name):
                        errors = StringIO()
                        with patch.object(sys, "argv", ["tunnelscope", *arguments, "--output", str(target)]), \
                                patch.object(tunnelscope, operation, return_value={"schema_version": 1}) as run, \
                                redirect_stderr(errors), redirect_stdout(StringIO()), \
                                self.assertRaises(SystemExit) as stopped:
                            tunnelscope.main()
                        self.assertEqual(stopped.exception.code, 1)
                        run.assert_not_called()
                        self.assertTrue("output directory" in errors.getvalue() or "output path" in errors.getvalue()
                                        or "refusing to overwrite" in errors.getvalue())
            self.assertFalse((root / "missing").exists())

    def test_valid_probe_output_keeps_existing_overwrite_behavior(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "probe.json"
            target.write_text("previous report", encoding="utf-8")
            report = {"schema_version": 1, "kind": "probe", "results": []}
            with patch.object(sys, "argv", ["tunnelscope", "probe", "127.0.0.1", "--output", str(target)]), \
                    patch.object(tunnelscope, "probe", return_value=report) as run, redirect_stdout(StringIO()):
                tunnelscope.main()
            run.assert_called_once()
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), report)

    def test_hard_link_alias_cannot_overwrite_any_offline_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sender, receiver = root / "sender.json", root / "receiver.json"
            sender.write_text('{"schema_version":1,"kind":"probe","results":[]}', encoding="utf-8")
            receiver.write_text('{"schema_version":1,"kind":"receiver_observations","observations":[]}', encoding="utf-8")
            originals = (sender.read_bytes(), receiver.read_bytes())
            commands = (
                (["html", str(sender)], sender, "--output"),
                (["combine", str(sender), str(receiver)], receiver, "--output"),
                (["correlate", str(sender), str(receiver)], sender, "--output"),
                (["correlate", str(sender), str(receiver)], receiver, "--html"),
            )
            for index, (arguments, source, option) in enumerate(commands):
                alias = root / f"alias-{index}{'.html' if option == '--html' or arguments[0] == 'html' else '.json'}"
                try:
                    os.link(source, alias)
                except OSError as error:
                    self.skipTest(f"test filesystem does not support hard links: {error}")
                with self.subTest(command=arguments[0], option=option):
                    errors = StringIO()
                    with patch.object(sys, "argv", ["tunnelscope", *arguments, option, str(alias)]), \
                            redirect_stderr(errors), redirect_stdout(StringIO()), self.assertRaises(SystemExit) as stopped:
                        tunnelscope.main()
                    self.assertEqual(stopped.exception.code, 1)
                    self.assertIn("must differ", errors.getvalue())
                    self.assertEqual((sender.read_bytes(), receiver.read_bytes()), originals)


if __name__ == "__main__":
    unittest.main()

"""Check installed report workflows without importing the repository checkout.

Run after ``python -m pip install .`` with ``python -I scripts/check_installed.py``.
The isolated flag removes the working directory and PYTHONPATH from imports.
"""

import copy
from importlib import metadata
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import tunnelscope
from tunnelscope_core._version import VERSION
from tunnelscope_core.markdown import render_report_markdown
from tunnelscope_core.reports import correlate_reports, format_report, summarize_results
from tunnelscope_core.sanitize import sanitize_reports
from tunnelscope_core.view import render_report_html


def main():
    distribution = metadata.distribution("tunnelscope")
    installed = Path(distribution.locate_file("tunnelscope.py")).resolve()
    checkout = Path(__file__).resolve().parents[1] / "tunnelscope.py"
    if Path(tunnelscope.__file__).resolve() != installed or installed == checkout:
        raise RuntimeError("Expected the installed distribution, not checkout imports")
    if distribution.version != VERSION or tunnelscope.VERSION != VERSION:
        raise RuntimeError("Installed metadata and runtime versions disagree")

    probe_id = "a" * 32
    results = [{"probe_id": probe_id, "payload_bytes": 64, "status": "acknowledged", "attempt": 1}]
    probe = {"schema_version": 1, "kind": "probe", "tunnelscope_version": VERSION,
             "target": {"ipv4": "127.0.0.1", "port": 9471},
             "results": results, "summary": {"by_payload_size": summarize_results([64], results)}}
    receiver = {"schema_version": 1, "kind": "receiver_observations",
                "receiver": {"bind_ipv4": "127.0.0.1", "port": 9471},
                "observations": [{"probe_id": probe_id, "payload_bytes": 64, "ack_send_status": "sent"}]}
    joined = correlate_reports(probe, receiver)
    before = copy.deepcopy(joined)
    clean, = sanitize_reports([joined])
    text = format_report(clean)
    html = render_report_html(clean)
    markdown = render_report_markdown(clean)
    checks = (
        joined == before,
        joined["input_versions"] == {"probe": VERSION, "receiver": None},
        "Correlation: 1/1" in text,
        "data:image/png;base64," in html,
        "Sanitized report" in html,
        "## Observations (1 of 1 rows)" in markdown,
        len(markdown) <= 24000,
    )
    if not all(checks):
        raise RuntimeError(f"Installed report workflow checks failed: {checks}")
    markdown.encode("ascii")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / "report.json"
        source.write_text(json.dumps(clean), encoding="utf-8")
        for output_format in ("text", "markdown"):
            command = [sys.executable, "-I", "-m", "tunnelscope", "show", str(source),
                       "--format", output_format]
            shown = subprocess.run(command, check=True, capture_output=True, encoding="utf-8")
            target = root / f"summary.{output_format}"
            subprocess.run([*command, "--output", str(target)], check=True, capture_output=True)
            if target.read_bytes() != shown.stdout.encode("utf-8"):
                raise RuntimeError(f"Installed {output_format} export differs from stdout")
            refused = subprocess.run([*command, "--output", str(target)], capture_output=True)
            if refused.returncode != 1 or target.read_bytes() != shown.stdout.encode("utf-8"):
                raise RuntimeError(f"Installed {output_format} export must refuse overwrites")
        invalid_documents = ['{"schema_version":1,"kind":"probe","results":[],"results":[]}']
        invalid_documents.extend('{"schema_version":1,"kind":"probe","results":[],"extra":' + token + '}'
                                 for token in ("NaN", "Infinity", "-Infinity", "1e400", "-1e400"))
        target = root / "invalid-summary.md"
        for document in invalid_documents:
            source.write_text(document, encoding="utf-8")
            rejected = subprocess.run([*command, "--output", str(target)], capture_output=True)
            if (rejected.returncode != 1 or rejected.stdout or target.exists()
                    or b"invalid JSON report" not in rejected.stderr):
                raise RuntimeError("Installed report loading must reject ambiguous or non-finite JSON")
    print(f"Installed TunnelScope {VERSION}: correlation, sanitize, text, HTML/logo, Markdown and file exports passed")


if __name__ == "__main__":
    main()

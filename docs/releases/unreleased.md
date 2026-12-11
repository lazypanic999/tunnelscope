# Unreleased

Changes on `main` since [v0.9.6](v0.9.6.md). They are not on PyPI yet. When
the next version is prepared, rename this file to that version and start a new
empty one. Also search the docs for "after v0.9.6" and drop those qualifiers,
and update the version in the README install line.

There is no wire-protocol change. Probe reports can carry one new optional field,
`exit_reason`, when a run was interrupted.

## Protect diagnosis files created during a run

`diagnose` now creates its JSON and HTML files exclusively, so another process
creating an output file after the initial checks cannot have its file replaced.
`correlate --html` applies the same protection to its HTML output. Dangling
symlinks are refused before either command starts its work.

## Save text and Markdown summaries directly

`tunnelscope show REPORT --output summary.txt` saves a new UTF-8 file.
Add `--format markdown` for an issue-ready summary. Existing destinations,
including aliases of the input report, are refused even if they appear after
the initial checks. Omitting `--output` preserves the terminal summary.
See [Markdown report export](../markdown-reports.md).

## Windows receiver no longer stops on unrelated receive errors

Windows reports an ICMP port unreachable for an earlier reply as
`WSAECONNRESET` (10054) on the receiver's next `recvfrom`. A late ACK to a
probe socket that had already timed out was enough to stop the receiver with
`exit_reason: socket_error`. Every later probe then had no receiver entry, which
looks like loss on the path. The receiver now skips that notice on Windows and
does not count it toward `--max-packets` (#76).

Windows also fails `recvfrom` with `WSAEMSGSIZE` (10040) when a datagram is
larger than the 8193-byte buffer, where Linux truncates it. One stray large
datagram stopped a Windows receiver. It is now counted and skipped, as on
Linux (#77). Other receive errors still stop the receiver. If either skipped
error occurs, the report records both counts and `show` displays them (#84).

Ctrl+C did not interrupt a waiting Windows receiver: Windows does not wake a
blocking socket wait for it, so the capture was saved only when the idle
timeout ran out (up to 120 seconds with the field-report settings). On Windows
the receiver now waits in 0.25-second slices against its own idle deadline, so
Ctrl+C saves the capture within a fraction of a second.
The Windows sender waits for replies the same way, so Ctrl+C during a probe no
longer waits for the reply timeout (up to 5 seconds).
A second Ctrl+C while the capture is being written no longer loses it: the
receiver finishes the write and then exits as interrupted.

## Ctrl+C during a probe keeps what was measured

Stopping a plain `probe` with Ctrl+C used to discard every attempt. The finished
attempts are now saved with `"exit_reason": "interrupted"`, a new optional
field that complete reports do not have. `search`, `compare-fragmentation` and
`diagnose` are unchanged. `show`, the HTML view and the Markdown export say how
many of the planned attempts were recorded.

## Port unreachable is named

A probe to a port with nothing listening came back as a bare `socket_error`
with the OS message. For connection-refused errno values (111 and 61 on Linux
and macOS, 10054 and 10061 on Windows), `show` now adds a line saying no
receiver was likely listening, and that a firewall can send the same answer.
`probe` prints a short note on stderr so stdout stays JSON (#78). The
Markdown export now adds a `Port unreachable attempts` fact line for probe
reports and lab reports that wrap one, so a pasted report shows the count
too (#82).

## Clearer errors

A host name that does not resolve now says which name and address family
failed, instead of `[Errno 11001] getaddrinfo failed`. An address literal used
with the other `--family`, such as `::1 --family ipv4`, also gets the fix in the
message.

Hand-edited or truncated reports with a non-string probe ID in a lab case, or a
non-integer status count, now fail with `Error: ...` instead of a Python
traceback. The same goes for non-integer `return_status_counts`, and for a
missing stored no-ACK figure combined with a bad count in the HTML view. These
were found by mutating every field of the example reports and of each report
kind nested inside them.

`correlate` and `combine` now say what each input file actually is when the
kinds are wrong, and `correlate` recognises the receiver and sender reports
given in the wrong order.

## Receiver shows probes as they arrive

`tunnelscope receive` prints one line per accepted probe with its size, source,
run and probe ID prefixes, and whether the reply send succeeded. This makes a
firewall or address mistake obvious during the run instead of after it.
With `--output`, it also says where the capture will be saved and that one
Ctrl+C stops early, and prints `Saved receiver.json: N probes; exit: ...` once
the file is written, so it is clear when the file is safe to copy.
`--quiet` turns it off. Calling `receive()` from Python stays quiet by default.

The sender commands (`probe`, `search`, `compare-fragmentation`, `diagnose`)
print one line per attempt on stderr with the size, attempt number, mode and
outcome. Stdout stays JSON. `--quiet` turns these off too.

The HTML view of a receiver report now has a "Receiver capture" card with the
exit reason, listening address, probe count and reply settings.
The text summary from `show receiver.json` also names the listening address,
for example `listening on 127.0.0.1:9471` or `listening on [::1]:9471`, when
the report records it (#93, thanks to @jwalith4418-Mj). The Markdown export
lists the receiver's exit reason and listening address as well.
The `Listening on` line printed when the receiver starts now puts an IPv6
address in brackets, for example `Listening on [::1]:9471`, matching the
reports. IPv4 lines are unchanged, and scripts that split the port off at
the last colon keep working.

The HTML view of a probe report now has a "Port unreachable" card when any
attempt got a connection-refused error, matching the line in `show`.

## Stability promise

[docs/stability.md](../stability.md) lists what 1.x keeps stable: the
schema-version-1 JSON reports, the wire format, the subcommands and their
options, exit codes and which output goes to stdout or stderr. View wording,
Python imports and lab scripts are not covered.

## Testing

CI now runs on Python 3.14 as well (#81). The IPv6 delivery test is skipped on hosts
where `::1` cannot be bound, instead of failing. A mutation test breaks every field
of the example reports one at a time and requires a clean error (#85).
The WireGuard labs pass private keys on stdin, because the AppArmor profile
for `wg` on Ubuntu 26.04 runners refuses key files under `/tmp` (#106).

## Docs

The [two-endpoint guide](../bidirectional.md) now covers opening UDP 9471 to
the sender only (ufw, firewalld, Windows) and reading a run where nothing comes
back (#79).

## Reject ambiguous fields and non-finite numbers in JSON reports

Offline commands now reject duplicate field names in the same JSON object,
including nested objects and observation rows, instead of silently keeping the
last value. The error names the input file and duplicate key, and no output is
written. Non-standard numeric constants (`NaN`, `Infinity`, `-Infinity`) and
numbers that overflow the finite floating-point range are rejected as well,
including in fields that a view does not display. Finite numbers, words inside
strings and BOM-marked PowerShell exports remain supported.

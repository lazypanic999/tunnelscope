# Stability from v1.0

From v1.0.0, TunnelScope follows [semantic versioning](https://semver.org/)
for the interfaces listed here. A 1.x release can add to them but will not
remove or change them. Anything not listed can change in any release.

Version 1.0 is a promise about these interfaces, not a claim of field
coverage. The paths it has been tested on are listed in the
[README](../README.md#where-it-has-been-tested); independent VPN evidence is
still tracked in [#2](https://github.com/lazypanic999/tunnelscope/issues/2).

## Stable in 1.x

**JSON reports.** Reports keep `schema_version: 1`. Fields documented in the
[usage and JSON reference](usage-and-report-reference.md) keep their names,
types and meaning. New optional fields can appear, as `exit_reason` did, so
readers should ignore fields they do not know. The six report kinds stay
readable: `probe`, `receiver_observations`, `probe_receiver_correlation`,
`bidirectional_comparison`, `fragmentation_comparison` and `diagnosis`.
Every report that v1.0.0 can read stays readable in later 1.x releases.

**Wire format.** Probes and ACKs keep the `TS01` header. A 1.x sender and a
1.x receiver work together in either combination, and with v0.9 releases
for the features both sides have.

**Command line.** The subcommands `receive`, `probe`, `search`,
`compare-fragmentation`, `diagnose`, `combine`, `correlate`, `show`,
`sanitize` and `html` keep their documented options and defaults. A default
that limits traffic or exposure, such as refusing wildcard binds, will not be
relaxed in 1.x.

**Exit codes.** `0` means the command finished, `1` means an error (with an
`Error: ...` line on stderr), and `130` means it was stopped with Ctrl+C. An
interrupted `probe` still prints, and with `--output` saves, the finished
attempts.

**Output streams.** `probe`, `search`, `compare-fragmentation`, `combine` and
`correlate` print their JSON report on stdout, also when `--output` saves a
copy. `diagnose` writes its JSON and HTML files instead. Progress lines and
notes go to stderr, so stdout stays valid JSON. The receiver's first stdout line is
`Listening on HOST:PORT`, with an IPv6 host in brackets, so scripts can take
the port from after the last colon.

## Not covered

- The wording and layout of text, HTML and Markdown views. Parse the JSON
  instead.
- Progress lines on stderr, other than appearing on stderr.
- Python imports. `tunnelscope_core` is internal. The functions in
  `tunnelscope` used by the labs and tests are kept where practical, but they
  are not a supported API in 1.x.
- Lab scripts under `labs/` and helper scripts under `scripts/`.

## Breaking changes

A change to anything in "Stable in 1.x" waits for 2.0. If a 1.x release turns
out to break one by mistake, that is a bug: report it, and the next patch
release restores the old behavior.

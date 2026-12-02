# Realm measurements from an event log

`cca-measurements-log` reconstructs Arm CCA Realm measurements from a TCG2
event log. It uses the Realm model in `cca-realm-measurements` and the RMM
types in `cca-rmm`.

## Command line

From the workspace root, run:

```sh
cargo run -p cca-measurements-log -- /path/to/ccel /path/to/images.digests
```

The first argument is the raw TCG2 log. The optional second argument is a
checksum file in `sha256sum` or `sha512sum` format, with hashes matching those
in the event log. Its file paths are resolved relative to the checksum file.
The command prints the reconstructed RIM and REM values.

## Library

The public API is [`EventLogParser`][parser-source] and
[`MeasurementImages`][parser-source]. Pass a mutable [`Realm`][realm-source]
to `EventLogParser::parse_tcg_log`; the parser updates its measurements. See
the [library example][library-source].

The [measurement log document][log-format] describes the format
and how the log reaches a verifier.

[parser-source]: src/event_log.rs
[realm-source]: https://github.com/veraison/cca-realm-measurements/blob/main/src/realm.rs
[library-source]: src/lib.rs
[log-format]: docs/measurement-log.md

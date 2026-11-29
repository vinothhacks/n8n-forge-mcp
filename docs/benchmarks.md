# Benchmarks

The release gate records the following historical `v1.0.0` baseline for `x86_64-pc-windows-msvc`. These are repository-reported values. This documentation pass did not reproduce the measurements. [Release gate, section 6](RELEASE_GATE.md#6-performance-soak--portability-gate)

| Reported measurement | Windows x64 baseline | Scope |
| --- | --- | --- |
| Stripped binary | 17.13 MiB (17,964,032 bytes) | Release executable. |
| Idle working set | 17.24 MiB | Warm stdio session after `initialize` and `tools/list`, with catalog metadata open. |
| Warm FTS5 search | Under 2 ms | Reported for the 200-workflow synthetic corpus. |
| Cold startup | About 95–180 ms | Process spawn and zstd catalog verification. |

The tracked U04 acceptance case populates an index from 200 synthetic workflows, exercises a warm filtered query, and checks a **single** measured call against a 50 ms threshold. The release gate presents a separate P95 target. The tracked case supplies neither a sample distribution nor a percentile estimate. The release gate does not provide a hardware model, raw timings, or a sample count for this baseline. [U04 source](../tests/wiremock_n8n/u01_u18_acceptance.rs#L284)

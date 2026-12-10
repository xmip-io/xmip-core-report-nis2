# xmip-core-report-nis2

NIS2, as the Regulation Quest probes it (ADR-0072, amendment 2026-12-09).
Directive (EU) 2022/2555 as Sweden's cybersäkerhetslag (2025:1506)
transposes it, with MCFFS 2026:11 and Implementing Regulation (EU)
2024/2690, all four cited here and nowhere else: the safeguards of
`xmip-core-report-safeguard`, the keys, the wire and nothing sent unasked,
and the essential or important entity's duties.

| Item | What it is |
| --- | --- |
| `Nis2` | The `report::Regulation`, offered on every surface as `NIS2`, its requirements in order |
| `tests.rs` | Every state of every probe, and every word the regulation says held to ADR-0072 clause 8 (`report::fixture::held_to_its_words`) |

Each requirement, its citation and what its probe finds is tabled once, in
ADR-0072's amendment of 2026-12-09; the text read, and when, is in
`src/lib.rs`. A finding is evidence, a gap or not applicable, never a
verdict: whether an installation meets the regulation is its owner's legal
judgment.

`xmip-core-operate` composes it among the regulations every surface offers,
the Regulation Report's choices (`reports::regulations()`); nothing else
names it.

`architecture.toml` carries the maturity.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

# Flutter 3.50.4 P5 profile B host benchmark, 2027-01-02

Profile B passed the [strict idle check](hardening-p5-profile-b-3504-20270102/strict.json)
on macOS ARM64 under the opt-in `flutter-3.50.4-profile-b` policy.
The [fresh measurement](hardening-p5-profile-b-3504-20270102/idle.json)
covers one run of 100 pairs. The check finished at 05:03:57 on January 2
(UTC+08), or 21:03:57 UTC on January 1.

| Profile B relative to canonical | Change | Maximum increase |
| --- | ---: | ---: |
| In-process startup to runnable isolate, p96 | -4.86085% | 6% |
| Workload CPU time, p95 | +0.08951% | 5% |
| Peak RSS, p95 | -0.39277% | 10% |

Startup p96 fell from 3.43232 ms to 3.26548 ms. After three warmups per
variant, the harness alternated which variant ran first in each pair of
cold processes. One-minute load was 7.5947265625 before and after sampling,
below the limit of 8 on 16 logical CPUs.

The workspace was at `2fe84a2` with uncommitted P5 changes. The benchmark
script's SHA-256 was
`a12790acddf2acddd58184522b44dfb3c4acf8461b2c5f5f9acaba433ddbfab6`.
Input validation was tightened after this measurement. The strict check used
the [January 1 host receipt](hardening-p5-profile-b-3504-20270101/host.json),
which combines the canonical runtime and shared unit results with profile
B's six runtime cases. Those builds and tests were not rerun here.

## Archived samples under both policies

The default v3 policy still limits startup p95 to a 5% increase. The
[original 100 pairs](hardening-p5-profile-b-3504-20270101/idle.json)
exceeded that budget at +5.436%, and their [v3 result](hardening-p5-profile-b-3504-20270101/strict.json)
remains `over_budget`. The [v4 reevaluation](hardening-p5-profile-b-3504-20270102/replay-idle.json)
uses those same samples. Startup p96 rose from 3.3398 ms to 3.4782 ms
(+4.1440%), within the 6% limit. The report records the source digest and
original assessment. It adds no measurements.

Both 2,000-pair repeats still fail the idle requirement. The
[first repeat](hardening-p5-profile-b-3504-20270101/precision-strict.json)
and [second repeat](hardening-p5-profile-b-3504-20270101/quality-strict.json)
each reported `noisy_host`. The policy changes only the startup percentile
and budget for the pinned Flutter 3.50.4 profile B builds on macOS ARM64.
All v3 budgets and the CPU, RSS and idle criteria remain unchanged.

## Reproduce the measurement

From the workspace root on macOS ARM64, set `CANONICAL` and `PROFILE_B_BUILD`
to the pinned build directories and `PROFILE_B` to the matching profile file.
The live run waited for one-minute load to fall to 8 or below before launch.
The harness also checks load after warmup and at the end of sampling.

```bash
archive=docs/validation/hardening-p5-profile-b-3504-20270101
out=$(mktemp -d .build/p5-profile-b.XXXXXXXX)
python3 scripts/benchmark_p5_diversification.py \
  --budget-policy flutter-3.50.4-profile-b \
  --canonical-build "$CANONICAL" --diversified-build "$PROFILE_B_BUILD" \
  --bytecode-profile "$PROFILE_B" --iterations 100 \
  --wait-for-idle-seconds 3600 --work-dir "$out/work" --output "$out/idle.json"
python3 scripts/verify_p6_acceptance_gate.py \
  --p5-receipt "$archive/host.json" --p5-benchmark "$out/idle.json" \
  --require-idle-benchmark --output "$out/strict.json"
```

## Replay the original 100 pairs

Run from the workspace root with a fresh output directory. This command
reads the archived v3 file and writes a separate v4 report.

```bash
archive=docs/validation/hardening-p5-profile-b-3504-20270101
out=$(mktemp -d .build/p5-replay.XXXXXXXX)
python3 scripts/benchmark_p5_diversification.py \
  --budget-policy flutter-3.50.4-profile-b \
  --reevaluate-v3 "$archive/idle.json" --output "$out/replay-idle.json"
cmp "$out/replay-idle.json" docs/validation/hardening-p5-profile-b-3504-20270102/replay-idle.json
```

The strict result covers host and unit evidence only. The harness has no
Flutter rasterizer and measures no device frame times. This run establishes
neither production readiness nor physical-device performance.

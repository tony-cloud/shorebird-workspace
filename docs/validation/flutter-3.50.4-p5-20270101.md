# Flutter 3.50.4 P5 host validation, 2027-01-01

All 12 encrypted runtime checks passed on macOS ARM64 at workspace
`9dba83f`. The [host report](hardening-p5-host-3504-20270101.json)
covers two fresh 4,368-step builds. Both used Dart 3.14.4 (`e5239ac`)
in place of the stale bootstrap SDK in generated `toolchain.ninja` files.
No tracked source changed for that substitution.

| Runtime | Passed modes | Direct loader rejections | Fresh-base recoveries |
| --- | ---: | ---: | ---: |
| [Canonical](hardening-p5-control-host-3504-20270101.json) | 6 | 31 | 62 |
| [Diversified A](hardening-p5-diversified-host-3504-20270101.json) | 6 | 32 | 64 |

Each build ran one body replacement case, structural and full replacement
in regular and PRODUCT modes, and PRODUCT full replacement with FFI.
The unit suites passed 32 Python and 24 Dart tests. The updater suite
passed 581 tests and ignored one.

At `9dba83f`, `dart-sdk/tools/test_aot_bytecode_patch.py`
changed the main value from 1 to 2 with a matching patch. Canonical input
and an independently generated foreign profile both returned a profile
mismatch and preserved the original values. The run used Dart 3.14.4
stable on macOS ARM64 and Python 3.15.1. The temporary development seed
and foreign profile were removed. The foreign profile ID was
`sha256:f386ab31bdbc87c5ec215a8da1faa411b813a11926808a27a8e5e446b566cbe1`.

## Second development profile

Profile B passed all six encrypted modes on macOS ARM64 at `bf9a06a`.
This run is separate from the 12 checks at `9dba83f`. The
[build and run receipt](hardening-p5-profile-b-3504-20270101/receipt.json)
records B's 4,368-step build at `f26254d` with Dart 3.14.4 (`e5239ac`).
Compare `build_b.artifacts` with `build_artifact_sha256.B` to match the
build outputs to the tested binaries.

The [PRODUCT FFI receipt](hardening-p5-profile-b-3504-20270101/host-acceptance.json)
lists 32 direct loader rejection cases. Each case recovered on a fresh
base for both source and from-dill baselines, giving 64 recoveries.
Signing warned that specifying `:` in a path is deprecated. The fixture
passed. It did not exercise group callbacks, physical iOS, the CLI archive
differ or server signature verification.

In separate bytecode probes, VM A rejected B and canonical input, and VM B
rejected A and canonical input. Both kept the original value of 1, then
returned 2 after loading their own matching patch. Subsequent malformed
or incompatible patches left the value at 2.

The [compiler-only run](hardening-p5-multiseed-3504-20270101.json) at `892be08`
produced 16 unique profiles and 16 distinct component bodies. Repeating
the same seed reproduced identical bytes. The profiled compiler refused
both a canonical patch base and one from a different profile.

## Host performance

Profile A [passed all idle budgets](hardening-p5-benchmark-idle-3504-20270101.json).
After three warmups per variant, the harness interleaved
100 cold processes per variant in A/B/B/A order. One-minute load averaged
7.88 before and after the run, below the limit of 8 on 16 logical CPUs.

| Profile A relative to canonical | Median | p95 | Budget |
| --- | ---: | ---: | ---: |
| In-process startup to runnable isolate | +0.065% | -2.761% | 5% |
| Workload CPU time | -0.284% | -0.007% | 5% |
| Peak RSS | -0.315% | -0.240% | 10% |

Profile B's performance remains unaccepted. In its first
[idle run](hardening-p5-profile-b-3504-20270101/idle.json) of 100 pairs,
in-process startup p95 rose from 3.272 ms to 3.449 ms (+5.436%), exceeding
the 5% budget. Workload CPU p95 (+0.492%) and peak RSS p95 (-0.236%)
stayed within budget. The [strict check](hardening-p5-profile-b-3504-20270101/strict.json)
reported `over_budget` and exited with status 1.

The predeclared 2,000-pair repeat at `bf9a06a` also failed acceptance.
One-minute load rose from 7.716 to 9.143, above the idle limit of 8.0.
The [repeat strict check](hardening-p5-profile-b-3504-20270101/precision-strict.json)
reported `noisy_host`, so the p95 changes for startup (-0.832%), workload
CPU (-0.375%) and peak RSS (-0.236%) cannot establish a pass.

The final planned run waited 22 minutes 41 seconds for 19 consecutive
load readings at or below 5.75 over 90.075 seconds. The unmodified harness
then ran 2,000 pairs. Load rose from 7.607 to 10.484, and the strict check
again reported `noisy_host` and exited with status 1. The p95 changes were
-0.561% for startup, +0.457% for workload CPU and -0.314% for peak RSS.
Neither repeat established why the first run exceeded the startup budget
or cleared profile B for performance.

Run `gzip -dc precision-idle.json.gz > precision-idle.json` in the archive
directory to recover the repeat samples. Use the same command with the
corresponding filenames for the final samples and load readings.

| Record | SHA-256 of uncompressed data |
| --- | --- |
| [Repeat samples](hardening-p5-profile-b-3504-20270101/precision-idle.json.gz) | `49b9d5502efffd3aee23bedd749a9e7d425d541e835418566e54d62afd6aa58a` |
| [Final preflight readings](hardening-p5-profile-b-3504-20270101/quality-load.jsonl.gz) | `c4ed1db656f79bff7cb15bab26ebcde87ca37a6ad89f1861f7ca36048ae69c74` |
| [Final samples](hardening-p5-profile-b-3504-20270101/quality-idle.json.gz) | `e32bfb56cfbaeaf54d47743dd9e52953caf08a66ffc72d6c68777f900ee5557f` |
| [Final strict check](hardening-p5-profile-b-3504-20270101/quality-strict.json) | `7136b30aee7d33b83727696ba60241e343b59e3149330ad5fe983912520e4d40` |

The host harness has no Flutter rasterizer and measured no device frame times.

## Transport

The [local report](hardening-p5-transport-3504-20270101.json) matched the
JSON from [Actions job 164554953352](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53139869225/job/164554953352)
at `9dba83f` byte for byte. All 17 checks passed, covering six Dart HTTPS
cases, four offline SPKI policy cases, five Rust updater tests and two Go
provider tests. No request reached the HTTP downgrade endpoint.
[Artifact 18402597943](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53139869225/artifacts/18402597943)
had ZIP SHA-256 `9f128188605ad671599d7f98c011281dc40529858369abfcc764c84b5a8467cc`.

The loopback checks exclude plugin transports, public dependency isolation,
artifact admission and upstream publication.

## Reproduce the probes

Run from the workspace root with the two build directories, the diversified
build's matching profile, a tooling Dart executable, the PRODUCT platform
dill and a fresh output directory. Set `DART` to an absolute path so it
also works inside `shorebird`. Both the encrypted runtime probe (shown
here in diversified FFI mode) and the transport probe need the package
configuration generated from Shorebird's lockfile.

```bash
(cd shorebird && "$DART" pub get --enforce-lockfile)
PACKAGES="$PWD/shorebird/.dart_tool/package_config.json"
python3 scripts/verify_encrypted_aot_runtime.py \
  --build-dir "$DIVERSIFIED" --tooling-dart "$DART" --work-dir "$OUT/ffi" \
  --bytecode-profile "$PROFILE" --full-replacement-ffi
python3 scripts/benchmark_p5_diversification.py \
  --canonical-build "$CANONICAL" --diversified-build "$DIVERSIFIED" \
  --bytecode-profile "$PROFILE" --iterations 100 --wait-for-idle-seconds 3600 \
  --output "$OUT/idle.json"
python3 scripts/verify_p5_transport_security.py \
  --dart "$DART" --packages "$PACKAGES" --include-native --output "$OUT/transport.json"
```

For the other modes, replace `--full-replacement-ffi` with no mode flag,
`--structural`, `--structural --product`, `--full-replacement` or
`--full-replacement --product`. Use a fresh work directory each time.
For canonical runs, use `"$CANONICAL"` and omit `--bytecode-profile "$PROFILE"`.

Run the compiler probe at `892be08` with its matching inputs.

```bash
python3 scripts/verify_p5_multi_seed.py --seeds 16 --dart "$DART" \
  --platform "$PRODUCT_DILL" --output "$OUT/multiseed.json"
```

## Scope

The [December 30 format check](hardening-p5-extraction-3504-20261230.json)
is historical. It found 213 differing bytes in a 1,533-byte body and 32
additional header bytes. Its export result was `null`. This validation
covers development profiles on the host. It provides no physical-device
results, independent assessment of extraction or hook resistance, or
production certification.

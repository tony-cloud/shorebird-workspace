# iOS patch-route performance

See the [protocol 3 iPad results](#protocol-3-on-a-physical-ipad-2026-12-20-utc)
for the signed R2 build. Earlier sections use different releases and baselines.

## First on-device numbers

Measured 2026-11-03 on a physical iPad Pro 13-inch (M4), release mode, development
signing (no JIT, no debugger), with the then-current iOS engine build
`.agents/builds/engine-ios-native-host-gate-ci-final-20261102` (the tables below, up to
the update section; the update re-measures with a rebuilt engine). Raw data, per-run
values and caveats: [validation/ios-patch-route-benchmarks-20261103.json](validation/ios-patch-route-benchmarks-20261103.json).
App and harness: `testapps/patch_perf_bench/` (`tool/` has the build/run/aggregate scripts).

Variants (same source): **V0** stock-style AOT (TFA + inlining, no patch runtime);
**V1** patchable AOT, `interpreter-structural` release, unpatched; **V2** V1 plus a
real `shorebird patch ios` (local server, device download, encrypted envelope)
changing exactly one function; **V3** `interpreter-full` release, unpatched (the
bundled replacement base runs the whole app in the interpreter); **V3p** V3 plus a
full-replacement patch (control, identical to V3). 3 cold launches each; values are
median over runs of per-run median / p90. Ratio is to V0.

| metric (unit) | V0 | V1 patchable AOT | V2 one fn patched | V3 full interp |
|---|---|---|---|---|
| numeric loop (ms/rep) | 6.17 / 6.68 | 6.18 / 6.59 (1.0x) | 123 / 124 (20.0x) | 117 / 118 (18.9x) |
| virtual+interface calls (ms) | 2.25 / 2.27 | 7.46 / 7.57 (3.3x) | 98.6 / 99.5 (43.9x) | 112 / 114 (50x) |
| List/Map ops (ms) | 4.74 / 4.97 | 31.8 / 32.3 (6.7x) | 82.6 / 83.1 (17.5x) | 83.7 / 84.4 (17.7x) |
| string building (ms) | 12.5 / 12.7 | 35.9 / 36.2 (2.9x) | 61.9 / 63.2 (5.0x) | 63.0 / 63.6 (5.1x) |
| object allocation (ms) | 6.80 / 6.90 | 176 / 177 (25.9x) | 210 / 214 (30.9x) | 185 / 188 (27.2x) |
| AOT calls kernel, trivial (ns/call) | 1.4 / 2.0 | 76.5 / 77.0 (54x) | 120 / 121 (86x) | 35.2 / 36.8 |
| kernel calls AOT leaf (ns/call) | 1.0 / 1.0 | 81.4 / 81.9 (78x) | 24.2 / 24.8 (23x) | 18.7 / 19.0 |
| frame build (ms) | 0.72 / 1.05 | 2.02 / 3.82 (2.8x) | 2.30 / 4.00 (3.2x) | 5.80 / 6.25 (8.1x) |
| frame total span (ms) | 1.39 / 1.72 | 2.23 / 4.13 (1.6x) | 2.45 / 4.23 (1.8x) | 5.97 / 6.44 (4.3x) |
| frames > 8.4 ms (of ~1200) | 0 | 0 | 0 | 6-9 |

## Conclusions

- **Patchable AOT vs normal AOT.** Pure arithmetic is unchanged (1.0x). The cost
  is per non-inlined static call/constructor: about 75-80 ns in V1 against about
  1 ns in V0, so small-object allocation is 26x slower, List/Map 6.7x, virtual
  dispatch 3.3x. Frame build is 2.8x slower, but no frame missed the 120 Hz budget.
  The binary grows from 2.5 MB to 47 MB (structural profile retains all
  declarations). The ~75 ns was an unoptimized call path, not inherent: see the
  update section below, which removes it.
- **Interpreter slowdown.** About 19-20x on arithmetic vs stock AOT (matches the
  reported 20x), 17.5x List/Map, 5x strings, 44-50x virtual calls, ~27-31x
  allocation. Versus V1 (which already pays call overhead) it is 20x on arithmetic,
  3.9x List/Map, 1.7x strings, 13x virtual calls, 1.2x allocation.
- **Transitions.** AOT to patched function: about 120 ns/call (about 45 ns over the V1
  AOT call). Interpreted to AOT leaf: about 24 ns/call (full interpreter 18.7 ns).
- **Frames.** The light list workload (27 items/frame each doing a 2000-iteration
  kernel) costs 0.72 ms (V0), 2.0 ms (V1), 2.3 ms (V2), 5.8 ms (V3) build time. Even
  fully interpreted, no frame exceeded 16.7 ms on the M4. Raster time is 0.07-0.08 ms
  for V1-V3 vs 0.43 ms for V0 (unexplained). Heavier build() work would hit the
  interpreter factor directly.

## Update: direct calls to patchable functions

The ~75-80 ns per call was a code-generation artifact: every call to a patchable
function went through the `CallStaticFunction` stub and a `PatchStaticCall` runtime
call (stack walk and static-call-table lookup). AOT call sites now load the target
`Function` from the object pool and call through `Function::entry_point`, which
the bytecode patch installer already swaps (dart-sdk `5d8c94d9aad`; the same commit
also stops marking private/final/sealed `dart:` classes as extendable in structural
mode). Host microbenchmark (M-series, product AOT, `--no-tfa --shorebird-structural-patching`,
`.agents/patch-call-diag/bench.dart`, ns/iter): non-inlined static call 88.6 to 1.9,
constructor allocation 88.9 to 2.7, closure call 88.7 to 3.3, List/Map mix 93.6 to 38.9.

### Re-measured on the iPad (2026-11-03, after the fix)

Same device, app, workloads, signing and protocol as above (3 cold launches per
variant, median over runs of per-run median / p90). Engine:
`.agents/builds/engine-ios-direct-calls-20261103` (same GN args as the previous
engine except the Dart SDK pin, dart-sdk `5d8c94d9aad`). V0 was re-measured in the
same session as a control; V3 was not re-measured. Raw data and per-run values:
[validation/ios-patch-route-benchmarks-direct-calls-20261103.json](validation/ios-patch-route-benchmarks-direct-calls-20261103.json).
"Before" is the first table above.

| metric (unit) | V0 before / after | V1 before | V1 after | V2 before | V2 after |
|---|---|---|---|---|---|
| numeric loop (ms/rep) | 6.17 / 6.63 | 6.18 (1.0x) | 6.63 (1.00x) | 123 (20.0x) | 118 (17.9x) |
| virtual+interface calls (ms) | 2.25 / 2.41 | 7.46 (3.3x) | 7.29 (3.0x) | 98.6 (43.9x) | 97.9 (40.6x) |
| List/Map ops (ms) | 4.74 / 5.14 | 31.8 (6.7x) | 8.55 (1.67x) | 82.6 (17.5x) | 45.8 (8.9x) |
| string building (ms) | 12.5 / 13.8 | 35.9 (2.9x) | 20.9 (1.51x) | 61.9 (5.0x) | 44.2 (3.2x) |
| object allocation (ms) | 6.80 / 6.93 | 176 (25.9x) | 11.5 (1.66x) | 210 (30.9x) | 215 (31.0x) |
| AOT calls kernel, trivial (ns/call) | 1.4 / 1.5 | 76.5 (54x) | 1.73 (1.2x) | 120 (86x) | 31.4 (21x) |
| kernel calls AOT leaf (ns/call) | 1.0 / 0.8 | 81.4 (78x) | 1.51 (1.8x) | 24.2 (23x) | 24.2 (29x) |
| frame build (ms) | 0.72 / 0.70 | 2.01 (2.8x) | 2.10 (3.0x) | 2.29 (3.2x) | 2.12 (3.0x) |
| frame total span (ms) | 1.39 / 1.28 | 2.23 (1.6x) | 2.75 (2.1x) | 2.45 (1.8x) | 2.40 (1.9x) |
| frames > 8.4 ms (of ~1200) | 0 / 0 | 0 | 0 | 0 | 0 |
| `App.framework/App` | 2.55 MB / 2,387,872 B | 47.1 MB | 44,969,968 B | same as V1 | same as V1 |

Ratios in parentheses are to the V0 of the same column set (before: previous
session; after: this session's control). The V0 control itself drifted 5-12%
slower between the two sessions (device state), so compare ratios. The earlier
App sizes were reported as "MB" without a recorded method; the new ones are exact
`ls -l` bytes (44.97 MB decimal), so the apparent size reduction is not
established; V1/V0 size is 18.5x before and 18.8x after.

What changed on device:

- The per-call cost is gone: AOT-to-kernel-tag calls 76.5 to 1.7 ns and
  kernel-calls-AOT-leaf 81.4 to 1.5 ns in V1. Object allocation went from 26x to
  1.66x of stock AOT, List/Map from 6.7x to 1.67x, strings from 2.9x to 1.51x,
  virtual calls only from 3.3x to 3.0x (not investigated; likely interface
  dispatch without TFA/devirtualization rather than static-call cost).
- Frame build time did not improve (2.0 to 2.1 ms, still 3x V0); the cause
  was not investigated (the static-call path is evidently not the bottleneck there). The V1 frame figures come from a single valid run (display
  asleep on the others), so treat the 2.75 ms V1 span as noisy. No frame exceeded
  8.4 ms in any variant.
- V2 (one function patched) is still bounded by the interpreted function: numeric
  and virtual rows are unchanged (about 18-41x). Rows that call unchanged AOT
  classes from the interpreted function improved: List/Map 82.6 to 45.8 ms and
  strings 61.9 to 44.2 ms. AOT-to-patched-function calls dropped from 120 to
  31.4 ns/call (the remaining cost is the transition into the interpreter); object
  allocation did not improve, 210 to 215 ms (not investigated; the allocation
  kernel runs inside the interpreted function).
- App size of V1 stays ~19x stock AOT: the structural profile still retains all
  declarations. The direct-call change did not shrink it in a way that can be
  distinguished from measurement-method differences.

### Closed-world devirtualization (2026-11-04)

Engine `.agents/builds/engine-ios-closed-world-20261104`, dart-sdk `2513af5688a`
(retention fix `8427e6f83ca`, closed-world devirtualization with a per-class override
guard `b2eba1f1541`/`50cd4d83fbe`, Smi-cast stub fix `55c2c26c92c`, and `2513af5688a`
which fixes a `gen_snapshot` segfault in the guard diamond that made the first attempt
at `9bca9efe122` unable to build the bench app). V0 control, V1, V2 and a new variant
**V2o** (V1 plus a patch that adds `HeavyChip extends Chip` overriding `Chip.weight`, an
AOT hot-path getter; kernel_tag 3 confirms it is active) were run in one session, 3 cold
launches each, all frame windows with the display awake. Raw data:
[validation/ios-patch-route-benchmarks-closed-world-20261104.json](validation/ios-patch-route-benchmarks-closed-world-20261104.json).
The bench app gained `Chip` and a 1000-call `Chip.weight` loop in each list item plus
an AOT micro (`aot_hotpath_getter`, 2M calls) in all variants, so frame absolutes are not
identical to the earlier sessions; compare same-session V0 ratios.

Ratios to the same-session V0 (original / direct calls / closed world):

| metric | V1 | V2 | V2o (closed world) |
|---|---|---|---|
| numeric loop | 1.00 / 1.00 / 1.01 | 20.0 / 17.9 / 19.4 | 19.3 |
| virtual+interface calls | 3.32 / 3.02 / 3.38 | 43.9 / 40.6 / 45.9 | 45.8 |
| List/Map ops | 6.71 / 1.67 / 1.81 | 17.5 / 8.9 / 9.4 | 9.2 |
| string building | 2.88 / 1.51 / 1.42 | 4.96 / 3.20 / 3.13 | 3.10 |
| object allocation | 25.9 / 1.66 / 1.72 | 30.9 / 31.0 / 30.3 | 30.4 |
| AOT calls kernel, trivial | 54 / 1.18 / 1.12 | 86 / 21.5 / 20.9 | 69 |
| kernel calls AOT leaf | 78 / 1.83 / 2.28 | 23 / 29 / 31 | 34 |
| frame build | 2.80 / 3.01 / 2.43 | 3.19 / 3.05 / 2.96 | 2.68 |
| frame total span | 1.60 / 2.14 / 1.78 | 1.76 / 1.87 / 1.85 | 1.66 |
| AOT hot-path getter (new) | - / - / 3.87 | - / - / 4.55 | 4.58 |
| `App.framework/App` | 47.1 MB / 44,969,968 B / 48,996,848 B | same as V1 | same as V1 |

(V0 App is 2,387,872 B in the last two sessions.) Closed-world medians for V1: virtual
7.17 ms, List/Map 8.70 ms, alloc 11.9 ms, frame build 1.71 ms (V0 2.12 / 4.82 / 6.92 ms /
0.70 ms).

Findings, honestly:

- On the iPad the closed-world work did **not** produce a measurable micro-benchmark
  gain over direct calls: V1 virtual dispatch (3.0x to 3.4x), List/Map (1.67x to 1.81x)
  and allocation (1.66x to 1.72x) are within session noise or slightly worse; strings
  improved a little (1.51x to 1.42x). Frame build for V1 went from 3.0x to 2.4x of V0
  (1.71 ms vs 0.70 ms), the one clear on-device improvement, but the earlier V1 frame
  figure came from a single valid run and the workload changed (Chip loop).
- The new AOT hot-path getter micro is 3.9x V0 in V1 (about 1.3 ns vs 0.33 ns per call),
  so this loop is not fully inlined to V0 level in the structural build even without
  any patch.
- **V2o (override fallback)**: adding the override moved the AOT hot-path getter from
  2.98 ms (V2) to 3.00 ms, i.e. no measurable fallback cost (+0.7%). V2 itself is 17%
  above V1 on this micro (2.98 vs 2.54 ms) with no override, so the guard path is not the
  cause of that difference. Frame build 1.89 ms (V2o) vs 2.08 ms (V2). The only large V2o
  difference is the tag call (31 to 103 ns), which is the interpreted `HeavyChip` allocation
  and call inside the patched function, not the guard. The patch with the override
  installed and ran (kernel_tag 3).
- **Size**: V1 `App` grew from 44,969,968 B to 48,996,848 B (+9%) at this engine
  despite the `dart:` retention fix (the app source also gained a few lines); the retention
  saving seen on the host (-29% snapshot) is not visible on the device build, and
  devirtualized/inlined code may have offset it. Not investigated.
- Transport: the XCUITest Local Network helper failed to start on every attempt
  (`Timed out while enabling automation mode`), so the device used a cloudflared tunnel
  to the local server (release upload over LAN, update traffic over the tunnel). This
  does not affect the measured on-device times.

## Deviations and limits

- The default `interpreter-body` release was built but its patch was rejected on
  device ("Bytecode patch introduces a library absent from the base snapshot"; app
  fell back to base), so V1/V2 use `interpreter-structural`. Cause not investigated.
- V0 is the fork's own Flutter/engine without the patch runtime; no upstream stock
  Flutter was used.
- In V2 only `patchedKernel(mode,n,Workset)` is patched; its virtual, collection and
  allocation kernels call unchanged AOT classes (mixed-mode). V3 gives pure
  interpreter numbers. `patchedKernel`/`aotLeaf` are `never-inline` in all variants.
- One device, 3 cold launches per variant; V1-V3 perform a startup update check
  (Local Network permission granted). Development signing (get-task-allow) was
  used to copy results out of the app container.

## Structural profile snapshot size after the dart: retention rule (host, 2026-11-03)

Host non-product `widgets.dart` (pure-Dart Flutter-like workload), `--no-tfa
--shorebird-structural-patching`: the dart: retention rule (private `dart:`
declarations are no longer roots; see `dart-sdk/docs/shorebird-structural-patching.md`)
shrinks the AOT ELF snapshot from 14.31 MB to 10.22 MB (-29%); instructions from
4.86 MB to 3.64 MB, dynamic-invocation forwarder code 0.90 to 0.60 MB, tear-offs
and method extractors 0.78 to 0.20 MB. Stock TFA AOT is 2.49 MB and plain `--no-tfa`
3.79 MB. Frame, virtual and mono timings are unchanged within noise (frame 67.8
vs 67.3 us). The rest of the gap to the 7.6 MB unsound prototype is the cost of keeping every
public selector (statically, dynamically, via tear-off) callable on the private
implementation classes (dart:typed_data alone is 0.96 MB).

## Mixed-mode linked AOT patches on the iPad (2026-11-04)

Route: the release is a normal TFA AOT App.framework, and the patch is a
complete AOT ELF plus link records (vmcode v1, `docs/ios-linker/`).
- Linked functions run from the signed release text.
- Unlinked functions run in the Dart VM's ARM64 simulator, built into the
  engine.
- The patch text is mapped read-only.

Setup:
- Engine: `tony-cloud/flutter` `tonycloud/ios-mixed-engine-20261104`.
- Dart: `tonycloud/ios-mixed-runtime-20261104`.
- Same iPad Pro 13-inch (M4).
- Three cold launches per variant.

The patch was delivered by a test-engine hook (`shorebird_mixed_dev_patch`)
that reads `Library/Application Support/shorebird/mixed_dev_patch.vmcode`,
bypassing the updater. Dataset:
`docs/validation/ios-mixed-mode-device-20261104.json`.

Variants (link percentages from the linker, Mach-O `--base`):
- **V0**: the release, no patch.
- **P0**: identical patch. 5498/5498 entries linked (100%).
- **P1**: `patchedKernel` KERNEL_TAG 1 → 2. 5490/5498 entries linked (99.50%
  of code bytes). The unlinked function also hosts the micro kernels, so every
  `micro/` metric except the getter runs simulated.
- **P2**: `Chip.weight` 3 → 4. 5496/5498 entries linked (99.91%). The getter is
  inlined into two callers, which are now unlinked.
- **REJ**: P1 with one ELF byte flipped. It was rejected ("vmcode ELF hash
  mismatch") and the release ran.

Correctness: `kernel_tag` was 2 in every P1 run, and 1 for V0, P0, P2 and REJ.

Median of the per-run medians (ratio vs V0):

| metric | unit | V0 | P0 | P1 | P2 | REJ |
|---|---|---:|---:|---:|---:|---:|
| micro/numeric_loop | µs/rep | 6222 | 6397 (1.03×) | 339106 (54.5×) | 6740 (1.08×) | 6218 (1.0×) |
| micro/virtual_interface_calls | µs/rep | 2258 | 2301 (1.02×) | 369619 (164×) | 2285 (1.01×) | 2349 (1.04×) |
| micro/list_map_ops | µs/rep | 4823 | 5180 (1.07×) | 184543 (38.3×) | 5257 (1.09×) | 5200 (1.08×) |
| micro/string_building | µs/rep | 13104 | 13358 (1.02×) | 97254 (7.4×) | 14116 (1.08×) | 14144 (1.08×) |
| micro/object_allocation | µs/rep | 6912 | 6691 (0.97×) | 249367 (36.1×) | 7559 (1.09×) | 7311 (1.06×) |
| micro/aot_hotpath_getter | µs/rep | 700 | 649 (0.93×) | 652 (0.93×) | 112318 (160×) | 700 (1.0×) |
| transitions/aot_calls_kernel_tag | ns/call | 1.50 | 1.50 (1.0×) | 165.5 (110×) | 1.52 (1.01×) | 1.42 (0.95×) |
| transitions/kernel_calls_aot_leaf | ns/call | 0.76 | 0.81 (1.07×) | 94.4 (124×) | 0.84 (1.1×) | 0.84 (1.11×) |
| transitions/kernel_loop_reference | ns/iter | 2.12 | 2.22 (1.05×) | 102.7 (48×) | 2.25 (1.06×) | 2.17 (1.02×) |

Reading:
- **Linked code runs at native speed.** P0, the untouched metrics of P1 and
  P2, and REJ are all within 0.93–1.11× of V0, which is run-to-run noise.
- **V0 on this engine matches earlier rounds.** It shows no cost from carrying
  the simulator and gates; the engine's text grows by 1.18 MB.
- **Simulated code costs 38–164× native.** String building is the exception
  at 7.4×, because it spends most of its time in linked runtime code.
  Virtual-call-heavy code is the worst case, since every dispatch to a linked
  target is a simulator → native transition.
- **A one-line change can move a whole hot loop into the simulator.** This
  happens when the changed function is inlined into it (P2) or is the loop's
  host (P1). Link percentage alone hides this: 99.9% linked can still mean a
  160× slower hot path.

Frame metrics are missing. Every run recorded 0 frames: a system local-network
permission dialog from another app (ETS6) stays on top of the screen, so the
bench app never becomes active. That dialog needs the user, and the frame
build/raster rows should be re-measured once it is dismissed.

## Signed path: CLI, server, updater, engine on the iPad (2026-11-04)

Same route and iPad as the previous section, but with no dev hook: `shorebird
release ios` / `shorebird patch ios` with `aot_patch_runtime_mode:
ios-aot-link`, published to the open-source server, downloaded, inflated and
signature/hash-checked by the device updater, then booted by the engine
(`shorebird_mixed_dev_patch=false`). Details: `docs/ios-linker/RUNTIME.md`
section 14. Dataset: `docs/validation/ios-mixed-mode-signed-device-20261104.json`.

| variant | patch | link % (code bytes) | unlinked | download | `kernel_tag` |
|---|---|---:|---:|---:|---:|
| V0 | release 1.0.0+1 | — | — | — | 1 |
| P0 identical | 1 | 100% | 0 | 41,242 B | 1 |
| P1 KERNEL_TAG 1→2 | 2 | 99.50107% | 8 (6080 B) | 41,477 B | 2 |
| P2 Chip.weight 3→4 | 3 | 99.91236% | 2 (1068 B) | 41,605 B | 1 |

The vmcode is 2,409,432 B in every case; downloads are bidiff+zstd against the
release data+text. Three cold launches each, after one download launch.

Median of the per-run medians (ratio vs V0):

| metric | unit | V0 | P0 | P1 | P2 |
|---|---|---:|---:|---:|---:|
| micro/numeric_loop | µs/rep | 6659 | 6169 (0.93×) | 351357 (52.76×) | 6691 (1.0×) |
| micro/virtual_interface_calls | µs/rep | 2350 | 2257 (0.96×) | 419026 (178.31×) | 2320 (0.99×) |
| micro/list_map_ops | µs/rep | 5220 | 4935 (0.95×) | 194804 (37.32×) | 5257 (1.01×) |
| micro/string_building | µs/rep | 14112 | 14186 (1.01×) | 106272 (7.53×) | 14164 (1.0×) |
| micro/object_allocation | µs/rep | 7645 | 7489 (0.98×) | 273723 (35.8×) | 7573 (0.99×) |
| micro/aot_hotpath_getter | µs/rep | 726 | 723 (1.0×) | 696 (0.96×) | 115990 (159.77×) |
| transitions/aot_calls_kernel_tag | ns/call | 1.535 | 1.485 (0.97×) | 184.92 (120.47×) | 1.52 (0.99×) |
| transitions/kernel_calls_aot_leaf | ns/call | 0.835 | 0.82 (0.98×) | 108.455 (129.89×) | 0.82 (0.98×) |
| transitions/kernel_loop_reference | ns/iter | 2.26 | 2.245 (0.99×) | 119.89 (53.05×) | 2.23 (0.99×) |

The ratios reproduce the dev-hook run: linked code is native, simulated hot
code is 36–178× slower (string building 7.5×), and the P2 getter is 160×
because its inlining callers are unlinked.

Also verified: rollback (the device returns to the previous patch, then to the
release), and two tampered patches rejected by the updater with the release
still running (`InstallHashMismatch` for a valid diff of another patch,
`InvalidPatchBytes` for a flipped byte).

Frames were not measured: the ETS6 local-network dialog of another app was
still on screen (checked at the start and end), so every run recorded 0
frames.

## Signed path with the pre-decoded interpreter on the iPad (2026-11-04)

The previous section's signed round repeated on an engine whose unlinked code
runs in the pre-decoded threaded interpreter (dart-sdk
`tonycloud/ios-fast-interp-20261104` 0f4fcf3f694, `docs/ios-linker/RUNTIME.md`
section 15; engine `tonycloud/ios-mixed-engine-20261104` 3de9503a936). Same
scripts, CLI, server and iPad; release 1.0.0+2; patches as before (P1 99.50%
linked, P2 99.91%; downloads 41,242 / 41,477 / 41,605 B). Dataset:
`docs/validation/ios-mixed-mode-signed-device-fastinterp-20261104.json`.

Median of the per-run medians, ratios vs each round's own V0 ("old" = the
previous signed round, decode-every-instruction simulator); the last column is
old time / new time on the variant where the metric is simulated:

| metric | unit | V0 old | V0 new | P0 old → new | P1 old → new | P2 old → new | P1/P2 speed-up |
|---|---|---:|---:|---:|---:|---:|---:|
| micro/numeric_loop | µs/rep | 6659 | 6274 | 0.93× → 1.0× | 52.76× → 4.76× | 1.0× → 0.98× | P1 11.8× |
| micro/virtual_interface_calls | µs/rep | 2350 | 2237 | 0.96× → 1.01× | 178.31× → 19.8× | 0.99× → 1.06× | P1 9.5× |
| micro/list_map_ops | µs/rep | 5220 | 5163 | 0.95× → 0.99× | 37.32× → 6.83× | 1.01× → 0.95× | P1 5.5× |
| micro/string_building | µs/rep | 14112 | 14057 | 1.01× → 0.97× | 7.53× → 2.64× | 1.0× → 0.98× | P1 2.9× |
| micro/object_allocation | µs/rep | 7645 | 7508 | 0.98× → 0.96× | 35.8× → 6.25× | 0.99× → 0.99× | P1 5.8× |
| micro/aot_hotpath_getter | µs/rep | 726 | 725 | 1.0× → 0.95× | 0.96× → 0.99× | 159.77× → 12.16× | P2 13.2× |
| transitions/aot_calls_kernel_tag | ns/call | 1.535 | 1.57 | 0.97× → 0.96× | 120.47× → 11.5× | 0.99× → 1.0× | P1 10.2× |
| transitions/kernel_calls_aot_leaf | ns/call | 0.835 | 0.835 | 0.98× → 0.97× | 129.89× → 21.54× | 0.98× → 1.0× | P1 6.0× |
| transitions/kernel_loop_reference | ns/iter | 2.26 | 2.17 | 0.99× → 1.0× | 53.05× → 4.43× | 0.99× → 1.0× | P1 12.5× |

- **Simulated code is now 2.6–21.5× native on the device** (was 7.5–178×),
  a 3–13× speed-up, matching the host numbers in RUNTIME.md section 15
  (4–21×). Numeric 4.8×, getter 12.2×, virtual 19.8×, simulator → native
  call 21.5×.
- Linked code and V0 are unchanged (P0 and untouched metrics 0.95–1.06×).
- Rollback and a tampered patch (`InstallHashMismatch`, release keeps
  running) behave as before.
- Frames still not measured: the ETS6 local-network dialog of another app was
  on screen at the start and end.

## Protocol 3 on a physical iPad (2026-12-20 UTC)

The signed production-mode release at `cee9517` used the
[R2 pins and overlay](ios-linker/PROTOCOL_3.md#r2-validation-on-the-mac)
(`d641f98`), Xcode 27 with iOS LTO disabled, a local service and a disposable
test authority. Harness `375370f` ran without a debugger on one 120 Hz iPad.
The measurement window ended on December 21 local time. The
[dataset](validation/ios-mixed-mode-protocol3-20261220.json) includes release
hashes, patch sizes, lifecycle reports and per-run measurements.

Each condition had three cold launches with ten seconds of foreground
animation per launch. The harness recorded frame timings for all 14,404
ticks. Each timing cell gives the median of the three run medians and the
median of the three run p90s in milliseconds. Counts sum all three runs.

| Condition | Build (median / p90) | Raster (median / p90) | Total span (median / p90) | Frames | > 8.4 ms | > 16.7 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| V0 release | 1.032 / 1.474 | 0.507 / 0.713 | 1.788 / 2.448 | 3,599 | 1 | 1 |
| P0 unchanged patch | 0.820 / 1.122 | 0.445 / 0.493 | 1.568 / 1.871 | 3,602 | 0 | 0 |
| P1 kernel tag | 2.093 / 2.587 | 0.535 / 0.650 | 2.924 / 3.382 | 3,601 | 0 | 0 |
| P2 UI weight | 1.162 / 1.477 | 0.445 / 0.495 | 1.904 / 2.191 | 3,602 | 0 | 0 |

One V0 frame exceeded both thresholds. P1 had the highest median build time
(2.03× V0) and total span (1.64× V0). No patched frame exceeded 8.4 ms in
this workload.

Microbenchmark times are medians of run medians in µs per repetition.
Ratios compare each patch with V0 from the same run series.

| Microbenchmark | V0 | P0 | P1 | P2 |
| --- | ---: | ---: | ---: | ---: |
| numeric_loop | 5,924 | 5,755 (0.97×) | 25,355 (4.28×) | 5,838 (0.99×) |
| virtual_interface_calls | 1,949 | 1,979 (1.02×) | 39,065 (20.04×) | 2,163 (1.11×) |
| list_map_ops | 4,369 | 4,526 (1.04×) | 31,383 (7.18×) | 4,589 (1.05×) |
| string_building | 11,847 | 12,223 (1.03×) | 32,544 (2.75×) | 12,329 (1.04×) |
| object_allocation | 6,237 | 6,324 (1.01×) | 41,357 (6.63×) | 6,328 (1.01×) |
| aot_hotpath_getter | 588 | 629 (1.07×) | 643 (1.09×) | 8,037 (13.67×) |

P1 changed the tag returned by one function. The five microbenchmarks that
exercise it took 2.75× to 20.04× their V0 median time.
The changed P2 getter took 13.67× its V0 time. Unchanged microbenchmarks
ranged from 0.97× to 1.11× V0. The frame results apply to this animation
on this device. An app that spends more of each frame in changed code may
see different timings.

The linker reused 100% of instruction bytes for P0, 99.532741% for P1 and
99.722663% for P2. Each reconstructed artifact occupied 2,753,496 bytes.
The corresponding deltas before transport encryption were 49,167, 49,181
and 49,259 bytes. These byte fractions do not measure how often changed
code executes. See the [device cycle](ios-linker/PROTOCOL_3.md#physical-ipad-cycle)
for the separate tamper test. This benchmark did not measure startup latency.

# Flutter 3.50.4 Linux validation, 2027-01-02

Linux x64 and ARM64 passed the hardened P4 lifecycle and P6 in-place repair
on GitHub-hosted Ubuntu VMs in [run 53205362068, attempt 1](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53205362068/attempts/1)
at [24bfb5e188607c6e6e1249354ed5754adcdb61e8](https://github.com/tony-cloud/shorebird-workspace/commit/24bfb5e188607c6e6e1249354ed5754adcdb61e8).
Both gates reported `emulator-or-vm-dev-keys` and an empty
`production_ready_targets`. This run used disposable keys and provides no
physical-device or production-key evidence.

| Job and runner | Lifecycle archive | Bytes | Archive SHA-256 |
| --- | --- | ---: | --- |
| [x64](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53205362068/job/164771391134) · `ubuntu-latest` | [18432303084](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53205362068/artifacts/18432303084) | 6098 | `e9839119f03cc5aaa0f286ae6124913484c909f702d38401f8873c4fd3a2c525` |
| [ARM64](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53205362068/job/164771391085) · `ubuntu-24.04-arm` | [18432598100](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53205362068/artifacts/18432598100) | 6298 | `c1b98059ca3f8d0d5d5508e4885a8fb2c3a573a4a055b2cab3bde8fa9b93b2d3` |

Earlier Ubuntu runs [53201266858](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53201266858)
and [53202853644](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53202853644)
failed synthetic rollback checks under Bash 5. The [installer](../../scripts/p6_linux_repair.py)
captures paths before the exit trap runs. Neither failed run counts as a lifecycle pass.

## What ran on Linux

Each job completed all 16 P4 stages and checked seven native ELF binaries.
The [workflow](../../.github/workflows/open-shorebird-ci.yml) required a native
host for each target. After signer rotation from generation 1 to 2, P4 checked
a writable copy with altered configuration. It refused the copy before Dart
started. P6 used the original protected installation with the server and proxy
stopped for all 12 launches per architecture.

1. Five launches ran paid `pro` patch 1.
2. Changing `shorebird.yaml` produced `config_digest_mismatch`. Restoring it
   and replacing the engine produced `module_mismatch`. In both cases Dart
   started the bundled `base` with no selection and both patch numbers at zero.
3. An in-place reinstall restored five `pro` launches with the same generation 2,
   epoch 1 grant and patch 1. The app marker retained its contents, device,
   inode and change time across all 12 launches. The signed release, protected
   files, enrollment receipt, final-host verification and export inventory
   matched before and after repair.

Only the disposable fixture installer used elevated privileges for deployment
changes and cleanup. The [launcher](../../scripts/p6_linux_launcher.py) recorded
13 distinct nonce-bound process proofs per architecture, including the
post-rotation launch. Real, effective, saved and filesystem UIDs were all 1001.
Inheritable, permitted, effective and ambient capabilities were zero and
`NoNewPrivs=1`. Both jobs confirmed cleanup of the protected installation,
receipt, staging file, private work and app state before issuing P6 evidence.
See the [CI procedure](../CI.md#linux-p4-and-paid-p6-in-place-repair) for the fixture and archive layout.

| Target | P6 observations | Gate | Minimum µs | p50 µs | p95 µs | Maximum µs |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| x64 | [Lifecycle](linux-paired-3504-20270102/x64/p6-lifecycle.json) | [Acceptance](linux-paired-3504-20270102/x64/p6-acceptance.json) | 91,924 | 92,974 | 93,651 | 93,651 |
| ARM64 | [Lifecycle](linux-paired-3504-20270102/arm64/p6-lifecycle.json) | [Acceptance](linux-paired-3504-20270102/arm64/p6-acceptance.json) | 16,360 | 16,399 | 16,550 | 16,550 |

Each row measures integrity-gate admission on the ten successful paid launches.
It excludes both refusals. These VM measurements establish neither end-to-end
startup time nor a performance budget.

## Independent engine checks

The [x64 package report](linux-paired-3504-20270102/x64/package.json) covers
[artifact 18432258193](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53205362068/artifacts/18432258193).
The [ARM64 package report](linux-paired-3504-20270102/arm64/package.json) covers
[artifact 18433336210](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53205362068/artifacts/18433336210).
Both hosted archive digests and tarball sidecars verified. The GN settings
selected hardened release builds without development exceptions at engine
revision `abce8153932c84e0322803c3dfd16611150945b2`. Each packaged
`libflutter_linux_gtk.so` matched its installed and reinstalled SHA-256 and
export verdict.

The [x64](linux-paired-3504-20270102/x64/exports.json) and
[ARM64](linux-paired-3504-20270102/arm64/exports.json) verdicts each counted
337 exports (limit 500), including 36 Shorebird exports (minimum 15) and
three Rust internals (limit four). Both passed the [V3 provider check](../../scripts/verify_export_surface.py)
with `--platform linux --require-v3-provider-exports`.

## Replay from the repository root

After checking archive identity, size and SHA-256, the macOS replay validated
each archived P4 report using the following command with `arch` set to `x64`
or `arm64` and `results` pointing to the extracted `linux-p4-desktop-e2e`
directory. Only CI used `--require-native-host`. The repository omits raw P4
reports and logs.

```sh
python3 scripts/verify_native_desktop_arch.py --platform linux --arch "$arch" \
  --lifecycle-report "$results/results.json"
```

The following [gate replay](../../scripts/verify_p6_acceptance_gate.py) uses
the checked-in receipts. Both macOS outputs matched CI byte for byte.
The static checks launched no application.

```sh
set -eu
reports=docs/validation/linux-paired-3504-20270102
for arch in x64 arm64; do
  python3 scripts/verify_p6_acceptance_gate.py --require-in-place-repair \
    --lifecycle "linux-$arch:hardened=$reports/$arch/p6-lifecycle.json" \
    | cmp - "$reports/$arch/p6-acceptance.json"
done
python3 scripts/verify_p6_acceptance_gate.py --require-in-place-repair \
  --lifecycle "linux-x64:hardened=$reports/x64/p6-lifecycle.json" \
  --lifecycle "linux-arm64:hardened=$reports/arm64/p6-lifecycle.json"
```

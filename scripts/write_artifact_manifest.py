#!/usr/bin/env python3
"""Write an open Shorebird artifact proxy manifest.

The artifact proxy expects this file at:

  /shorebird/<shorebird-engine-revision>/artifacts_manifest.yaml

It maps a custom Shorebird engine revision back to the upstream Flutter engine
revision for unchanged artifacts, and lists the artifact paths that should be
served from the open Shorebird mirror.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from artifact_routes import (BOOTSTRAP_PACKAGES, BOOTSTRAP_SOURCES, ENGINE_PREFIX, HOSTS,
                             MAVEN_EXTENSIONS, MAVEN_MODULES, maven_route)


DEFAULT_ARTIFACT_OVERRIDES = (
    *(f"flutter_infra_release/flutter/$engine/dart-sdk-{host}.zip"
      for host in ("linux-x64", "linux-arm64", "darwin-arm64", "darwin-x64", "windows-x64", "windows-arm64")),
    *(f"flutter_infra_release/flutter/$engine/{host}/font-subset.zip"
      for host in ("linux-x64", "linux-arm64", "darwin-arm64", "darwin-x64", "windows-x64", "windows-arm64")),
    *(f"flutter_infra_release/flutter/$engine/android-{arch}-release/{artifact}"
      for arch in ("arm", "arm64", "x64")
      for artifact in ("artifacts.zip", "symbols.zip", "linux-x64.zip",
                       "darwin-x64.zip", "windows-x64.zip")),
    "flutter_infra_release/flutter/$engine/linux-arm64-release/artifacts.zip",
    "flutter_infra_release/flutter/$engine/linux-arm64-release/linux-arm64-flutter-gtk.zip",
    "flutter_infra_release/flutter/$engine/linux-x64-release/artifacts.zip",
    "flutter_infra_release/flutter/$engine/linux-x64-release/linux-x64-flutter-gtk.zip",
    "flutter_infra_release/flutter/$engine/ios-release/artifacts.zip",
    "flutter_infra_release/flutter/$engine/flutter_patched_sdk_product.zip",
    *(f"flutter_infra_release/flutter/$engine/darwin-{arch}-release/FlutterMacOS.framework.zip"
      for arch in ("arm64", "x64")),
    *(f"flutter_infra_release/flutter/$engine/darwin-x64-release/{artifact}"
      for artifact in ("framework.zip", "gen_snapshot.zip", "artifacts.zip")),
    "flutter_infra_release/flutter/$engine/windows-x64-release/windows-x64-flutter.zip",
    "flutter_infra_release/flutter/$engine/windows-arm64-release/windows-arm64-flutter.zip",
    *(f"download.flutter.io/io/flutter/{artifact}/1.0.0-$engine/{artifact}-1.0.0-$engine.{extension}{checksum}"
      for artifact in ("flutter_embedding_release", "arm64_v8a_release",
                       "armeabi_v7a_release", "x86_64_release")
      for extension in ("jar", "pom", "maven-metadata.xml")
      for checksum in ("", ".sha1")),
)


def hardened_routes() -> tuple[str, ...]:
    """Required custom routes for the six-host distribution."""
    return (
        *(route for route in DEFAULT_ARTIFACT_OVERRIDES if route.startswith(ENGINE_PREFIX)),
        *(ENGINE_PREFIX + f'{host}/artifacts.zip' for host in HOSTS),
        ENGINE_PREFIX + 'flutter_patched_sdk.zip',
        BOOTSTRAP_SOURCES,
        BOOTSTRAP_PACKAGES,
        *(f'tools/patch-{host}.zip' for host in HOSTS),
        *(maven_route(module, ext, custom=True) for module in MAVEN_MODULES for ext in MAVEN_EXTENSIONS),
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--flutter-engine-revision",
        required=True,
        help="Upstream Flutter engine revision used for non-overridden artifacts.",
    )
    parser.add_argument(
        "--storage-bucket",
        default="shorebird",
        help="Bucket/path prefix under the Shorebird artifact mirror.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Output path. Writes to stdout when omitted.",
    )
    return parser.parse_args()


def yaml_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def build_manifest(flutter_engine_revision: str, storage_bucket: str) -> str:
    lines = [
        f"flutter_engine_revision: {yaml_quote(flutter_engine_revision)}",
        f"storage_bucket: {yaml_quote(storage_bucket)}",
        "artifact_overrides:",
    ]
    lines.extend(
        f"  - {yaml_quote(override)}" for override in DEFAULT_ARTIFACT_OVERRIDES
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    args = parse_args()
    manifest = build_manifest(
        flutter_engine_revision=args.flutter_engine_revision,
        storage_bucket=args.storage_bucket,
    )

    if args.output is None:
        sys.stdout.write(manifest)
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(manifest, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

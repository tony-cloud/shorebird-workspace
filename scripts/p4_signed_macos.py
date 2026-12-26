"""Admit a signed, read-only macOS publisher for disposable P4 runs."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat

import artifact_catalog as catalog
import dart_sdk_lock
import install_toolchain as installer
from p4_apple_lifecycle import need, require, sha256
import p4_local_scope as local
import signed_ios_launcher as launcher
import signed_ios_overlay as overlay


def check_path(path):
    need(path.is_absolute() and '..' not in path.parts
         and all(part.casefold() != 'application support' for part in path.parts),
         'Use absolute disposable paths outside Application Support')
    for entry in (*reversed(path.parents), path):
        need(not entry.is_symlink(), 'Use direct disposable paths')


def check_paths(args):
    for path in vars(args).values():
        if isinstance(path, Path):
            check_path(path)


def check_directories(work, output):
    need(os.getuid() == os.geteuid() != 0, 'Use the enrolled non-root macOS build account')
    for path in (work, output):
        check_path(path)
        directory = path if path.exists() else path.parent
        installer.signed_apple_volume(directory)
        installer._protect_parent(directory, verify_windows_acl=False)
        need(directory.is_dir(), 'Expected an external disposable directory')


def check_independent_inputs(args):
    mount = args.managed_install.parent.parent
    for source in (args.selection, args.local_scope, args.signer_trust, args.trust_dir, args.apple_profile):
        check_path(source)
        path = source.resolve(strict=True)
        need(not path.is_relative_to(mount) and not path.is_relative_to(args.transfer_store),
             'Keep the independent macOS inputs outside the install and transfer trees')


@dataclass(frozen=True)
class SignedMacOSCache:
    root: Path
    pins: dict
    inventory: bytes
    names: frozenset[str]
    deployment: dict

    @property
    def cli(self):
        return self.root.parent.parent / 'shorebird'

    @classmethod
    def open(cls, args, selected, scope_bytes):
        root = args.managed_install
        need(root.name == local.HOST and root.parent.name == selected['toolchain_id'][7:],
             'Expected the selected macOS toolchain slot')
        pins = dict(scope=local.APPLE_SCOPE, expected_sha256=args.cli_sha256,
                    expected_requirement=launcher.requirement(args.apple_identity, scope=local.APPLE_SCOPE))
        launcher.verify_install(root, **pins)
        deployment = installer._read(root / installer.SIGNED_MACOS_RECORD, 128 * 1024)
        record = catalog.strict_loads(deployment)
        expected = dict(schema_version=1, layout=installer.SIGNED_MACOS_LAYOUT, scope=local.APPLE_SCOPE,
                        scope_sha256=local.sha256(scope_bytes), toolchain_id=selected['toolchain_id'],
                        selection_sha256=local.sha256(catalog.canonical_json(selected)),
                        catalog_sha256=selected['catalog_sha256'], signing_identity=args.apple_identity,
                        build_uid=os.geteuid())
        require(isinstance(record, dict) and deployment == catalog.canonical_json(record)
                and all(type(record.get(k)) is type(v) and record[k] == v for k, v in expected.items()),
                'Signed macOS deployment differs from the selected producer')
        state = Path(record['state'])
        check_path(state)
        require(state.is_dir()
                and state.stat().st_uid == os.geteuid() and stat.S_IMODE(state.stat().st_mode) == 0o700
                and os.readlink(root / installer.APPLE_STATE) == str(state),
                'Signed macOS mutable state is not the enrolled private directory')
        installer.signed_apple_volume(state)
        inventory = (root / installer.MANIFEST).read_bytes()
        names = frozenset(row.split('\t', 3)[-1] for row in inventory.decode().splitlines())
        return cls(root, pins, inventory, names, record)

    def check_producer(self, transfer, selected, scope_bytes, signed, signer, release):
        lock = dart_sdk_lock.from_verified_local_catalog(
            signed, selected['catalog_sha256'], selected['dart_sdk_revision'], scope_bytes)
        require(self.deployment['sdk_members_sha256'] == lock['assets'][f'dart-sdk-{local.HOST}.zip']['members']['sha256'],
                'Signed macOS Dart SDK member index differs from the selected catalog')
        expected = {
            'shorebird_dart_sdk.pins': dart_sdk_lock.render(lock).encode(),
            'shorebird_artifact_trust.json': signer, 'shorebird_release_trust.json': release,
        }
        for directory in ('bin/internal', 'flutter/bin/internal'):
            internal = self.root / directory
            for name, data in expected.items():
                require(installer._read(internal / name, len(data)) == data,
                        'Signed macOS publisher has different SDK or trust inputs')
        # The stock CLI and Flutter must share the catalog and security policy.
        for name in (installer.CATALOG, installer.CATALOG + '.sig', 'toolchain_security.json'):
            require(sha256(self.root / 'flutter/bin/internal' / name) == sha256(self.root / 'bin/internal' / name),
                    'Signed macOS Flutter and CLI producer policies differ')
        sources = [row['sha256'] for row in signed['artifacts'] if row['path'] == installer.SOURCES]
        require(len(sources) == 1 and overlay.binding_schema(sources[0]) == (2, 'identity-only'),
                'Expected one macOS bootstrap archive with only the signing identity bound')
        audit = overlay.audit(transfer / installer.SOURCES, sources[0], selected, signed,
                              self.deployment['signing_identity'])
        encoded = catalog.canonical_json(audit)
        require(encoded == catalog.canonical_json(self.deployment['overlay'])
                and local.sha256(encoded) == self.deployment['overlay_sha256']
                and set(audit['files']) == set(overlay.binding_files(sources[0])),
                'Signed macOS source binding differs from the authenticated archive')
        files = {name: change['new_sha256'] for name, change in audit['files'].items()}
        files[overlay.RELEASER] = overlay.signed_release_sha256(sources[0])
        for name, expected_hash in files.items():
            path = self.root / name
            require(not path.is_symlink() and sha256(path) == expected_hash,
                    'Signed macOS publisher sources differ from the approved identity binding')
        self.verify()

    def verify(self):
        launcher.verify_install(self.root, **self.pins)

    def evidence(self):
        fields = ('layout', 'build_uid', 'overlay_sha256', 'scope_sha256', 'sdk_members_sha256')
        return {**{k: self.deployment[k] for k in fields}, 'cli_sha256': self.pins['expected_sha256'],
                'cli_requirement_sha256': local.sha256(self.pins['expected_requirement'].encode()),
                'protected_inventory_sha256': local.sha256(self.inventory),
                'deployment_sha256': local.sha256(catalog.canonical_json(self.deployment))}

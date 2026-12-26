"""Authenticate the operator-selected iOS publisher independently of its mount."""

import os
import re

import dart_sdk_lock
import install_toolchain as installer
import p4_lifecycle as p4
import p4_local_scope as local
import signed_ios_overlay
from p4_lifecycle import digest, require, wire


LAYOUT = 'shorebird-apple-signed-ios-v1'


def verify_identity_audit(root, transfer, selected, catalog, identity, record):
    sources = [row for row in catalog['artifacts'] if row['path'] == installer.SOURCES]
    require(len(sources) == 1, 'Expected one authenticated bootstrap source archive')
    source_digest = sources[0]['sha256']
    audit = record.get('overlay')
    version, kind = signed_ios_overlay.binding_schema(source_digest)
    fields = dict(schema_version=version, kind=kind, bootstrap_sources_sha256=source_digest,
                  cli_revision=selected['cli_revision'], flutter_revision=selected['flutter_revision'])
    require(isinstance(audit, dict) and audit.keys() == {*fields, 'files'}
            and all(type(audit[k]) is type(v) and audit[k] == v for k, v in fields.items())
            and isinstance(audit['files'], dict)
            and audit['files'].keys() == set(signed_ios_overlay.binding_files(source_digest)),
            'Expected the source binding approved for this bootstrap archive')
    encoded = p4.catalog.canonical_json(audit)
    require(record.get('overlay_sha256') == wire.H(encoded), 'Signed iOS source audit digest differs')

    # Derive both hashes from the authenticated source archive and the operator's certificate pin.
    expected = signed_ios_overlay.audit(transfer / installer.SOURCES, source_digest, selected, catalog, identity)
    require(encoded == p4.catalog.canonical_json(expected), 'Signed iOS source audit differs from approved sources')
    installed = {name: change['new_sha256'] for name, change in expected['files'].items()}
    installed[signed_ios_overlay.RELEASER] = signed_ios_overlay.signed_release_sha256(source_digest)
    for name, expected_hash in installed.items():
        path = root / name
        require(path.is_file() and not path.is_symlink() and digest(path) == expected_hash,
                f'Installed signed iOS source differs at {name}')
    return source_digest


class Publisher:
    def __init__(self, args, state, store):
        import signed_ios_launcher as launcher

        self.launcher = launcher
        self.cli, self.root = args.cli, args.managed_install
        self.pins = dict(expected_sha256=state['cli_sha256'], expected_requirement=state['cli_requirement'])
        match = re.search(r'certificate leaf = H"([A-F0-9]{40})"\Z', state['cli_requirement'])
        require(match and state['cli_requirement'] == launcher.requirement(match[1])
                and re.fullmatch('[a-f0-9]{64}', state['cli_sha256']),
                'Use the exact independent Developer ID signing requirement and CLI digest')
        require(self.cli == self.root.parent.parent / 'shorebird'
                and self.cli.resolve(strict=True) == self.cli and self.root.resolve(strict=True) == self.root,
                'Specify the canonical signed CLI and installation root')
        local.require_host(local.HOST)
        require(os.getuid() == os.geteuid() != 0, 'Use the enrolled non-root build account')
        for source in (args.local_scope, args.signer_trust, args.selection, args.trust_dir):
            path = source.resolve(strict=True)
            require(not path.is_relative_to(self.cli.parent) and not path.is_relative_to(args.transfer_store.resolve()),
                    'Keep the independent operator inputs separate from the installation and artifact store')
        self.selection = selected = installer._selection(args.selection)
        require(selected['security_profile'] == 'hardened' and selected['diversification_profile_id'] is None
                and self.root == self.cli.parent / selected['toolchain_id'][7:] / local.HOST,
                'Unexpected iOS toolchain or host')
        self.pin = store.pin_bytes()
        self.bundle = installer._read(args.trust_dir / 'p4-release-trust.json', 32 * 1024)
        require(installer._read(args.trust_dir / 'p4-root.json', 64 * 1024) == self.pin
                and selected['release_root'] == p4.b64(self.pin), 'Release root and publisher differ')
        signer = installer._read(args.signer_trust, 64 * 1024)
        raw_scope = installer._read(args.local_scope, local.MAX_SCOPE)
        scope = local.parse_scope(raw_scope)
        require(scope['scope'] == local.IOS_SCOPE, 'Expected the hardened iOS AOT link producer')
        local.validate_scope_binding(scope, selected, signer, self.bundle)
        trust = p4.release_trust.verify_bundle(self.bundle, self.pin, selected['min_delegations_version'],
                                               production=True, strict_history=True, at=p4.release_trust.now_text())
        transfer = args.transfer_store / 'shorebird/toolchains' / selected['toolchain_id'][7:]
        catalog = installer._read(transfer / installer.CATALOG, 8 * 1024 * 1024)
        signature = installer._read(transfer / (installer.CATALOG + '.sig'), 16 * 1024)
        signed, _ = p4.catalog.verify_catalog(
            catalog, signature, p4.catalog.strict_loads(signer), release_trust=trust, profile='hardened',
            engine_revision=selected['engine_revision'], upstream_engine_revision=selected['upstream_engine_revision'],
            toolchain_id=selected['toolchain_id'], catalog_sha256=selected['catalog_sha256'],
            diversification_profile_id=None)
        lock = dart_sdk_lock.from_verified_local_catalog(
            signed, selected['catalog_sha256'], selected['dart_sdk_revision'], raw_scope)

        self.launcher.verify_install(self.root, **self.pins)
        p4.require_installed_scope(self.root, raw_scope)
        p4.installed_local_record(self.root, transfer, selected, signed, scope)
        require(p4.json_file(self.root / '.shorebird-install/selection.json') == selected,
                'Installed selection differs from the independent producer')
        expected = {installer.CATALOG: catalog, installer.CATALOG + '.sig': signature,
                    'shorebird_dart_sdk.pins': dart_sdk_lock.render(lock).encode(),
                    'shorebird_artifact_trust.json': signer, 'shorebird_release_trust.json': self.bundle}
        for prefix in ('bin/internal', 'flutter/bin/internal'):
            internal = self.root / prefix
            for name, data in expected.items():
                require(installer._read(internal / name, len(data)) == data,
                        f'Signed publisher has a different {name}')
            descriptor = p4.json_file(internal / 'toolchain_security.json')
            require(descriptor['development_exceptions'] is False and all(
                descriptor.get(k) == selected[k] for k in ('security_profile', 'toolchain_id', 'release_root',
                                                           'min_delegations_version', 'diversification_profile_id')),
                    'Installed producer security descriptor differs')
        deployment = self.root / '.shorebird-install/signed-ios.json'
        record = p4.json_file(deployment)
        sdk_members = lock['assets'][f'dart-sdk-{local.HOST}.zip']['members']['sha256']
        bindings = dict(schema_version=1, layout=LAYOUT, scope=scope['scope'], scope_sha256=wire.H(raw_scope),
                        selection_sha256=scope['selection_sha256'], toolchain_id=selected['toolchain_id'],
                        catalog_sha256=selected['catalog_sha256'], signing_identity=match[1],
                        build_uid=os.geteuid(), sdk_members_sha256=sdk_members)
        require(all(type(record.get(k)) is type(v) and record[k] == v for k, v in bindings.items())
                and deployment.read_bytes() == p4.catalog.canonical_json(record),
                'Installed deployment differs from the signed iOS producer')
        source_digest = verify_identity_audit(self.root, transfer, selected, signed, match[1], record)
        self.identity = dict(**bindings, cli_sha256=state['cli_sha256'], root_sha256=wire.H(self.pin),
                             bootstrap_sources_sha256=source_digest,
                             cli_revision=selected['cli_revision'], flutter_revision=selected['flutter_revision'],
                             cli_requirement_sha256=wire.H(state['cli_requirement'].encode()),
                             deployment_sha256=digest(deployment), overlay_sha256=record['overlay_sha256'],
                             inventory_sha256=digest(self.root / installer.MANIFEST),
                             producer_record_sha256=scope['producer_record_sha256'])
        require(state.setdefault('producer', self.identity) == self.identity,
                'Signed iOS deployment changed between phases')

    def executable(self):
        path = self.launcher.verified_cli(self.root, **self.pins)
        require(path == self.cli, 'Signed CLI path changed')
        return path

"""Exercise the offline Android fixture's build and admission boundaries."""

import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

import hardened_lifecycle as lifecycle
import p4_lifecycle as p4
import p6_android_apk as builder


class AndroidApkTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.enterContext(patch.object(p4, 'ROOT', self.work))

    def file(self, name, data=b''):
        path = self.work / name
        path.parent.mkdir(exist_ok=True, parents=True)
        p4.write_private(path, data)
        return path

    def test_local_inputs_reject_linked_ancestors_and_parent_traversal(self):
        source = self.file('source/main.dart')
        self.assertEqual(builder.local(source), source)
        link = self.work / 'linked'
        link.symlink_to(source.parent, target_is_directory=True)
        for path in (link / source.name, source.parent / '..' / source.relative_to(self.work),
                     Path('source/main.dart')):
            with self.subTest(path=path), self.assertRaises(p4.LifecycleError):
                builder.local(path)

    def test_package_sources_require_local_framework_and_unlinked_files(self):
        root = self.work / 'flutter/packages/flutter'
        lib = root / 'lib'
        lib.mkdir(parents=True)
        path = self.work / 'package_config.json'

        def check(uri):
            path.write_text(json.dumps({'configVersion': 2, 'packages': [
                {'rootUri': uri, 'packageUri': 'lib/', 'name': 'flutter'}]}))
            builder.packages(path, 'flutter')

        with patch.object(builder, 'FLUTTER', self.work / 'flutter'):
            check(root.as_uri())
            # Asset-only Flutter dependencies do not ship Dart sources.
            assets = self.work / 'flutter_template_images'
            assets.mkdir()
            config = json.loads(path.read_bytes())
            config['packages'].append({'name': assets.name, 'rootUri': assets.as_uri(), 'packageUri': 'lib/'})
            path.write_text(json.dumps(config))
            builder.packages(path, 'flutter')
            for uri in ('https://example.invalid/test.dart', 'file://other/host', '../foo', self.work.as_uri()):
                with self.subTest(uri=uri), self.assertRaises((p4.LifecycleError, FileNotFoundError)):
                    check(uri)
            (lib / 'linked.dart').symlink_to(path)
            with self.assertRaisesRegex(p4.LifecycleError, 'Linked Dart'):
                check(root.as_uri())

    def test_fixture_checks_trust_policy_and_both_maven_artifacts(self):
        toolchain = 'sha256:' + '1' * 64
        version = '1.0.0-sb.' + '1' * 64
        security = dict(schema='open-shorebird.toolchain-security', contract_version=2,
                        security_profile='hardened', development_exceptions=False,
                        release_root=p4.b64(b'root'), min_delegations_version=1, toolchain_id=toolchain)
        run = SimpleNamespace(fixture=self.work, selected=security.copy(), trust=self.work, dart_sdk=self.work)
        self.file('revision', b'revision')
        pin = self.file('p4-root.json', b'root')
        manifest = dict(gitlinks={'dart-sdk': 'revision'}, testing_only=True, maven_version=version,
                        toolchain_id=toolchain, libflutter_sha256='2' * 64)
        files = [self.file('manifest.json', json.dumps(manifest).encode()),
                 self.file('toolchain_security.json', json.dumps(security).encode())]
        for module in ('arm64_v8a_release', 'flutter_embedding_release'):
            files.append(self.file(f'download.flutter.io/io/flutter/{module}/{version}/{module}-{version}.jar',
                                   module.encode()))
        self.file('SHA256SUMS', ''.join(f'{p4.digest(p)}  {p.relative_to(self.work)}\n' for p in files).encode())
        self.assertEqual(builder.inputs(run)[2:], tuple(files[2:]))
        for path in (pin, *files[2:]):
            original = path.read_bytes()
            path.write_bytes(b'changed')
            with self.subTest(path=path), self.assertRaises(p4.LifecycleError):
                builder.inputs(run)
            path.write_bytes(original)
        security['development_exceptions'] = True
        files[1].write_text(json.dumps(security))
        with self.assertRaisesRegex(p4.LifecycleError, 'hardened'):
            builder.inputs(run)

    def test_source_requires_current_loopback_service_and_private_session(self):
        run = SimpleNamespace(
            project=self.work, app_id='app', origin='https://127.0.0.1:41001',
            tls={name: self.file(name, name.encode()) for name in ('update-ca.der', 'update-ca.pem')},
            args=SimpleNamespace(build_diagnostics=True), platform='android', apple=None, account_session='dummy',
            private_inputs=[])
        self.file('lib/main.dart', b'main')
        account = self.work / 'lib/account_config.dart'
        p4.Lifecycle.write_account_config(run, account)
        p4.Lifecycle.write_yaml(run)
        with patch.object(p4, 'FIXTURE', self.work):
            policy = self.work / 'shorebird.yaml'
            source = policy.read_bytes()
            self.assertEqual(builder.validate_source(run), source)
            policy.write_bytes(source + b'selection_protocol: 2\n')
            with self.assertRaisesRegex(p4.LifecycleError, 'policy'):
                builder.validate_source(run)
            policy.write_bytes(source + b'selection_protocol: 3\n')
            self.assertEqual(builder.validate_source(run), policy.read_bytes())
            for field, value in (('app_id', 'other'), ('origin', 'https://example.invalid:443'),
                                 ('account_session', 'stale')):
                with self.subTest(field=field), patch.object(run, field, value), self.assertRaises(p4.LifecycleError):
                    builder.validate_source(run)
            account.chmod(0o644)
            with self.assertRaisesRegex(p4.LifecycleError, 'Account configuration'):
                builder.validate_source(run)

    def test_three_images_use_real_aot_entry_and_distinct_arm64_outputs(self):
        run = SimpleNamespace(dart_sdk=self.work, payload=self.work, project=self.work, app_packages='config')
        self.file('bin/dartaotruntime')
        frontend = self.file('bin/snapshots/frontend_server_aot.dart.snapshot')
        snapshot = self.file('tools/gen_snapshot')
        sdk = self.file('flutter_patched_sdk_product/platform_strong.dill')
        for constant, path in [('FRONTEND_SHA', frontend), ('GEN_SNAPSHOT_SHA', snapshot), ('PLATFORM_SHA', sdk)]:
            self.enterContext(patch.object(builder, constant, p4.digest(path)))
        self.enterContext(patch.object(builder, 'packages'))
        defines = []
        header = b'\x7fELF\x02\x01' + bytes(10) + b'\x03\x00\xb7\x00'

        second_override = None

        def command(step, *args):
            if step.startswith('compile-'):
                self.assertEqual(args[-1], self.work / 'lib/main.dart')
                self.assertIn('--aot', args)
                define, = [s for s in args if str(s).startswith('-DP4_CONTENT=')]
                defines.append(define)
                args[-2].write_bytes(define.encode())
            else:
                self.assertEqual(args[0], snapshot)
                self.assertIn('--strip', args)
                image = header + args[-1].read_bytes()
                if step == 'snapshot-paid-second' and second_override is not None:
                    image = second_override
                Path(args[3].removeprefix('--elf=')).write_bytes(image)

        images = builder.compile_aot(run, self.work, command)
        self.assertEqual(defines, ['-DP4_CONTENT=base', '-DP4_CONTENT=paid-first', '-DP4_CONTENT=paid-second'])
        self.assertEqual([p.read_bytes() for p in images], [header + define.encode() for define in defines])
        for name, second_override, error in (('base-copy', images[0].read_bytes(), 'distinct'),
                                             ('first-copy', images[1].read_bytes(), 'distinct'),
                                             ('wrong-abi', header[:-2] + b'\x3e\x00', 'ARM64')):
            work = self.work / name
            work.mkdir()
            with self.subTest(name=name), self.assertRaisesRegex(p4.LifecycleError, error):
                builder.compile_aot(run, work, command)

    def test_package_rejects_changed_baseline_engine_assets_and_other_abis(self):
        contents = {builder.BASE: self.file('libapp.so', b'base'),
                    builder.ENGINE: self.file('libflutter.so', b'engine'),
                    builder.ASSETS + 'shorebird.yaml': self.file('shorebird.yaml', b'signed')}
        path = self.work / 'release.apk'
        for changed in (None, *contents, 'lib/x86_64/libapp.so', 'lib/arm64-v8a/paid-second.so'):
            with self.subTest(changed=changed), zipfile.ZipFile(path, 'w') as package:
                for name, source in contents.items():
                    if name != changed:
                        package.write(source, name)
                if changed:
                    package.writestr(changed, b'wrong')
            if changed:
                with self.assertRaises(p4.LifecycleError):
                    builder.verify_contents(path, contents)
            else:
                builder.verify_contents(path, contents)

    def test_final_host_requires_measured_scope_and_disposable_signer(self):
        module = dict(platform='android', arch='aarch64', measurement='sha256:' + '1' * 64)
        manifest = dict(contract_version=2, development_exceptions=False, modules=[module])
        raw = json.dumps(manifest).encode()
        token = base64.urlsafe_b64encode(raw).rstrip(b'=')
        artifacts = SimpleNamespace(
            yaml=self.file('shorebird.yaml', b'shorebird_build_manifest: v2.' + token + b'.sig.trust\n'),
            base=self.file('base.so', b'baseline'), manifest_sha256=hashlib.sha256(raw).hexdigest(),
            signer_sha256='2' * 64)
        scope = {'base_artifact_hash': p4.digest(artifacts.base)}
        distribution = dict(package=p4.PACKAGE, version_code='1', evidence='apk-signing',
                            signer_sha256=[artifacts.signer_sha256], status='verified')
        target = dict(manifest_sha256=artifacts.manifest_sha256, compiled_yaml_sha256=p4.digest(artifacts.yaml),
                      scope=scope, baseline_sha256=p4.digest(artifacts.base))
        report = dict(stage='final-host', verified=True, content_verified=True, distribution_verified=True,
                      modules=[module], distribution=distribution, publication_targets=[target],
                      manifests=[dict(path=lifecycle.LOADER_PATHS['android'], manifest_sha256=artifacts.manifest_sha256)])
        builder.verify_report(json.dumps(report), artifacts, scope, manifest)
        for field, change in [('distribution', {'signer_sha256': ['0' * 64]}), ('distribution', {'package': 'other'}),
                              ('publication_targets', {'scope': {}}), ('publication_targets', {'baseline_sha256': ''}),
                              ('publication_targets', {'compiled_yaml_sha256': ''}), ('modules', {'arch': 'x86_64'})]:
            altered = deepcopy(report)
            (altered[field] if field == 'distribution' else altered[field][0]).update(change)
            with self.subTest(change=change), self.assertRaises((p4.LifecycleError, lifecycle.LifecycleError)):
                builder.verify_report(json.dumps(altered), artifacts, scope, manifest)


if __name__ == '__main__':
    unittest.main()

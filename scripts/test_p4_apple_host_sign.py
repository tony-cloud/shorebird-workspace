"""Focused fixture handoff tests with fake signers and local files."""

from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import stat
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile, ZipInfo

import p4_apple_host_sign as handoff
import p4_apple_lifecycle as apple
import p4_dalimaster_guest as guest
import p4_lifecycle as lifecycle


SESSION = '1' * 32
DIGEST = 'a' * 64
LEAF = 'b' * 64
PROFILE = 'c' * 64
IDENTITY = 'D' * 40
MACHO = bytes.fromhex('cffaedfe')


def write_fixture(parent):
    parent.mkdir(exist_ok=True)
    app = parent / apple.APP_NAME
    contents = {
        handoff.MAIN_EXECUTABLE: MACHO + b'main',
        apple.LIBUSB: MACHO + b'usb',
        handoff.APP_FRAMEWORK + '/Versions/A/App': MACHO + b'app',
        handoff.FLUTTER_FRAMEWORK + '/Versions/A/FlutterMacOS': MACHO + b'engine',
        handoff.APP_FRAMEWORK + '/Versions/A/Resources/flutter_assets/shorebird.yaml': b'\nauto_update: false\n',
        handoff.APP_FRAMEWORK + '/Versions/A/Resources/flutter_assets/base': b'baseline',
        'Contents/Info.plist': plistlib.dumps({'CFBundleIdentifier': apple.BUNDLE_ID,
                                               'CFBundleExecutable': 'dalimaster'}),
    }
    for relative, data in contents.items():
        path = app / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for relative in (handoff.APP_FRAMEWORK, handoff.FLUTTER_FRAMEWORK):
        framework = app / relative
        (framework / 'Versions/Current').symlink_to('A')
        (framework / framework.stem).symlink_to('Versions/Current/' + framework.stem)
    (app / handoff.APP_FRAMEWORK / 'Resources').symlink_to('Versions/Current/Resources')
    return app


def doc(path, value):
    path.write_bytes(handoff.canonical_json(value))
    return path


class HandoffTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.work = Path(temporary).resolve()

    def test_round_trip_preserves_code_and_self_contained_framework_links(self):
        app = write_fixture(self.work / 'input')
        archive = self.work / 'bundle.zip'
        handoff.archive_tree(app, archive)
        received = self.work / 'received'
        received.mkdir()
        restored = handoff.unpack_tree(archive, received)
        self.assertEqual(handoff.tree_digest(restored), handoff.tree_digest(app))
        self.assertEqual(handoff.code_layout(restored), handoff.code_layout(app))
        self.assertEqual(os.readlink(restored / handoff.APP_FRAMEWORK / 'Resources'),
                         'Versions/Current/Resources')

    def test_stripped_macho_digest_ignores_only_the_linkedit_vm_reservation(self):
        header = struct.pack('<IiiIIIII', 0xfeedfacf, 0x100000c, 0, 2, 1, 72, 0, 0)
        path = self.work / 'stripped'

        def write(span, payload):
            segment = struct.pack('<II16sQQQQIIII', 0x19, 72, b'__LINKEDIT', 0x4000, span,
                                  len(header) + 72, len(payload), 1, 1, 0, 0)
            path.write_bytes(header + segment + payload)
            return handoff.stripped_macho_digest(path)

        original = write(0x4000, b'payload')
        self.assertEqual(write(0x8000, b'payload'), original)
        self.assertNotEqual(write(0x8000, b'Payload'), original)

    def custom_zip(self, rows):
        archive = self.work / 'custom.zip'
        with ZipFile(archive, 'w') as z:
            for name, mode, data in rows:
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = mode << 16
                z.writestr(info, data)
        return archive

    def test_refuses_traversal_symlink_escape_special_and_aliases(self):
        folder = stat.S_IFDIR | 0o755
        regular = stat.S_IFREG | 0o644
        link = stat.S_IFLNK | 0o777
        root = [(apple.APP_NAME + '/', folder, b''),
                (apple.APP_NAME + '/A.framework/', folder, b'')]
        for extras in (
            [('../escape', regular, b'')],
            [('/etc/passwd', regular, b'')],
            [(apple.APP_NAME + '/A.framework/Bad', link, b'../../escape')],
            [(apple.APP_NAME + '/A.framework/Bad', link, b'/etc/passwd')],
            [(apple.APP_NAME + '/A.framework/Bad', link, b'Bad')],
            [(apple.APP_NAME + '/Mover', link, b'A.framework')],
            [(apple.APP_NAME + '/Device', stat.S_IFIFO | 0o644, b'')],
            [(apple.APP_NAME + '/Case', regular, b''), (apple.APP_NAME + '/case', regular, b'')],
        ):
            with self.subTest(extras=extras):
                extraction = self.work / 'receive'
                extraction.mkdir(exist_ok=True)
                with self.assertRaises(handoff.SigningError):
                    handoff.unpack_tree(self.custom_zip(root + extras), extraction)
                self.assertEqual(list(extraction.iterdir()), [])

    def test_refuses_count_expansion_and_oversized_member_before_extracting(self):
        archive = self.custom_zip([(apple.APP_NAME + '/', stat.S_IFDIR | 0o755, b''),
                                   (apple.APP_NAME + '/payload', stat.S_IFREG | 0o644, b'X' * 25)])
        extraction = self.work / 'receive'
        extraction.mkdir()
        for setting, value in (('MEMBERS_MAX', 1), ('MEMBER_MAX', 24), ('EXPANDED_MAX', 24), ('ZIP_MAX', 100)):
            with self.subTest(setting=setting), patch.object(handoff, setting, value):
                with self.assertRaises(handoff.SigningError):
                    handoff.unpack_tree(archive, extraction)
                self.assertEqual(list(extraction.iterdir()), [])

    def test_request_and_completion_reject_wrong_binding_and_noncanonical_json(self):
        request = {'v': 1, 'session': SESSION, 'slot': 'release', 'zip_sha256': DIGEST, 'size': 100}
        request_file = doc(self.work / handoff.REQUEST, request)
        self.assertEqual(handoff.read_request(self.work, SESSION, 'release'), request)
        for change in ({'session': '2' * 32}, {'v': True}, {'slot': 'paid-first'}, {'size': 0},
                       {'zip_sha256': DIGEST.upper()}, {'command': 'codesign'}):
            doc(request_file, {**request, **change})
            with self.assertRaises(handoff.SigningError):
                handoff.read_request(self.work, SESSION, 'release')
        request_file.write_text(json.dumps(request))
        with self.assertRaises(handoff.SigningError):
            handoff.read_request(self.work, SESSION, 'release')
        result = {'v': 1, 'session': SESSION, 'slot': 'release', 'input_sha256': DIGEST,
                  'signed_size': 1, 'signed_zip_sha256': DIGEST, 'profile_sha256': PROFILE, 'leaf_sha256': LEAF}
        path = doc(self.work / handoff.COMPLETE, result)
        self.assertEqual(handoff.read_completion(self.work, request, PROFILE, LEAF), result)
        for change in ({'session': '2' * 32}, {'slot': 'paid-second'}, {'input_sha256': LEAF},
                       {'profile_sha256': LEAF}, {'leaf_sha256': PROFILE}, {'signed_size': True}):
            doc(path, {**result, **change})
            with self.assertRaises(handoff.SigningError):
                handoff.read_completion(self.work, request, PROFILE, LEAF)

    def test_guest_checks_returned_app_content_before_native_verifier(self):
        app = write_fixture(self.work / 'build')
        destination = self.work / apple.APP_NAME

        def return_sealed(_ready, _timeout, _reason):
            archive = signing.root / 'release' / handoff.SIGNED
            returned = write_fixture(self.work / 'return')
            (returned / apple.PACKAGED_YAML).write_bytes(b'\nauto_update: true\n')
            handoff.archive_tree(returned, archive)
            request = handoff.read_request(archive.parent, SESSION, 'release')
            doc(archive.parent / handoff.COMPLETE, {
                'v': 1, 'session': SESSION, 'slot': 'release', 'input_sha256': request['zip_sha256'],
                'signed_size': archive.stat().st_size, 'signed_zip_sha256': apple.sha256(archive),
                'profile_sha256': PROFILE, 'leaf_sha256': LEAF,
            })

        run = SimpleNamespace(work=self.work, args=SimpleNamespace(build_timeout=15),
                              event=Mock(), wait_for=return_sealed)
        signing = handoff.GuestSigning(run, SESSION, PROFILE, LEAF)
        strict = Mock()
        with patch.object(handoff.NativeTools, 'code_digest', side_effect=apple.sha256):
            with self.assertRaisesRegex(handoff.SigningError, 'non-signature app content'):
                signing.exchange('release', app, destination, strict)
        strict.assert_not_called()
        self.assertFalse(destination.exists())
        with self.assertRaisesRegex(handoff.SigningError, 'slot order'):
            signing.exchange('paid-first', app, destination, strict)
        signing.cleanup()
        self.assertFalse(signing.root.parent.exists())

    def test_tamper_reseals_app_framework_before_outer_then_strictly_verifies(self):
        app = write_fixture(self.work / 'release')
        baseline = (app / apple.PACKAGED_YAML).read_bytes()
        shared = (app / apple.LIBUSB).read_bytes()
        native = Mock()
        native.code_digest.side_effect = apple.sha256
        timeline = []

        def native_call(*argv):
            timeline.append(argv[0])
            return SimpleNamespace(stdout=(
                f'  1) {IDENTITY} "Developer ID Application: Fixture ({apple.TEAM})"\n'.encode()
            ))

        native.run.side_effect = native_call
        claim = Mock(side_effect=lambda: timeline.append('claim'))
        approval = {'slot': 'tampered', 'code': handoff.code_layout(app)}
        with patch.object(handoff, 'public_signing_material',
                          return_value=(Path('/profile'), Path('/entitlements'), {})), \
             patch.object(handoff, 'verify_fixture'), \
             patch.object(handoff, 'verify_signatures') as strict:
            handoff.sign_fixture(app, approval, SimpleNamespace(identity=IDENTITY), native, claim=claim)
        self.assertEqual(timeline, ['security', 'claim', 'codesign', 'codesign'])
        codesign = [call.args for call in native.run.call_args_list if call.args[0] == 'codesign']
        self.assertEqual([call[-1] for call in codesign], [app / handoff.APP_FRAMEWORK, app])
        self.assertTrue(all('--deep' not in call and '--timestamp' in call for call in codesign))
        self.assertEqual(strict.call_count, 2)
        self.assertEqual((app / apple.PACKAGED_YAML).read_bytes(), handoff.mutate_policy(baseline))
        self.assertEqual((app / apple.LIBUSB).read_bytes(), shared)

    def test_operator_approval_digest_and_target_must_be_independent(self):
        app = write_fixture(self.work / 'approved')
        approval = {'v': 1, 'session': SESSION, 'slot': 'release', 'source_revision': apple.SOURCE_REVISION,
                    'toolchain_id': 'sha256:' + DIGEST, 'code': handoff.code_layout(app),
                    'release_zip_sha256': None, **dict.fromkeys(handoff._APPROVAL_DIGESTS, DIGEST)}
        path = doc(self.work / 'approval.json', approval)
        pin = apple.sha256(path)
        self.assertEqual(handoff.load_approval(path, pin, SESSION, 'release'), approval)
        for change in ({'tree_sha256': LEAF}, {'source_revision': ''}, {'toolchain_id': 'sha256:' + LEAF}):
            doc(path, {**approval, **change})
            with self.assertRaisesRegex(handoff.SigningError, 'independent operator digest'):
                handoff.load_approval(path, pin, SESSION, 'release')
        doc(path, {**approval, 'slot': 'tampered'})
        with self.assertRaisesRegex(handoff.SigningError, 'baseline pin'):
            handoff.load_approval(path, apple.sha256(path), SESSION, 'tampered')

    def test_frozen_tree_cannot_override_independent_managed_engine_pin(self):
        app = write_fixture(self.work / 'engine')
        native = Mock()
        native.code_digest.side_effect = apple.sha256
        approval = handoff.measurements(app, native)
        engine = app / approval['code'][handoff.FLUTTER_FRAMEWORK]
        engine.write_bytes(MACHO + b'different engine')
        approval['tree_sha256'] = handoff.tree_digest(app)
        with self.assertRaisesRegex(handoff.SigningError, 'approved native content'):
            handoff.verify_fixture(app, approval, native)
        native.run.assert_not_called()

    def test_unapproved_tree_and_code_layout_do_not_reach_native_tools(self):
        app = write_fixture(self.work / 'unapproved')
        approval = {'tree_sha256': handoff.tree_digest(app), 'code': handoff.code_layout(app)}
        for change, reason in (({'tree_sha256': DIGEST}, 'approved tree'), ({'code': {}}, 'approved code layout')):
            with self.subTest(change=change):
                native = Mock()
                with self.assertRaisesRegex(handoff.SigningError, reason):
                    handoff.sign_fixture(app, {**approval, **change}, SimpleNamespace(), native, claim=Mock())
                self.assertEqual(native.mock_calls, [])

    def test_transport_disables_config_forwarding_and_local_commands(self):
        known_hosts = self.work / 'host.pub'
        known_hosts.write_text('10.0.0.1 ssh-ed25519 test-public-key\n')
        ssh_key = self.work / 'ssh-key'
        ssh_key.touch(mode=0o600)
        args = SimpleNamespace(guest='builduser@10.0.0.1', known_hosts=known_hosts, ssh_key=ssh_key,
                               guest_work_dir=Path('/Users/builduser/work'), session=SESSION, slot='release')
        transport = handoff.PinnedSftp(args, self.work)
        self.assertEqual(transport.argv[0], '/usr/bin/sftp')
        self.assertIn('/dev/null', transport.argv)
        self.assertIn('-oStrictHostKeyChecking=yes', transport.argv)
        self.assertIn('-oClearAllForwardings=yes', transport.argv)
        self.assertIn('-oIdentityAgent=none', transport.argv)
        self.assertIn('-oPermitLocalCommand=no', transport.argv)
        self.assertTrue(transport.remote.endswith(f'/apple-signing/{SESSION}/release'))
        with self.assertRaisesRegex(handoff.SigningError, 'Unexpected host-native signing tool'):
            handoff.NativeTools(self.work).run('open', '/untrusted/dalimaster.app')

    def test_host_and_guest_codesign_arguments(self):
        app = write_fixture(self.work / 'signed fixture')
        (app / apple.PROFILE).write_bytes(b'profile')
        profile = apple.sha256(app / apple.PROFILE)
        leaf = hashlib.sha256(b'leaf').hexdigest()
        group = apple.TEAM + '.' + apple.BUNDLE_ID
        claims = {
            'com.apple.application-identifier': group,
            'com.apple.developer.team-identifier': apple.TEAM,
            'com.apple.security.app-sandbox': True,
            'com.apple.security.network.client': True,
            'com.apple.security.device.usb': True,
        }
        display = (f'TeamIdentifier={apple.TEAM}\nCodeDirectory flags=0x10000(runtime)\n'
                   f'Timestamp=now\nCDHash={IDENTITY.lower()}\n').encode()
        self.assertTrue(apple.DEVELOPER_ID.startswith('=anchor apple generic '))
        strict = ('--strict', '--test-requirement', apple.DEVELOPER_ID)
        deep = ('--verify', '--deep', *strict, app)
        usb = ('--verify', *strict, app / apple.LIBUSB)

        def extract(args, target):
            option, path = args
            self.assertEqual(path, target)
            self.assertTrue(option.startswith('--extract-certificates='))
            Path(option.split('=', 1)[1] + '0').write_bytes(b'leaf')

        def native_run(tool, *args, **kwargs):
            if args[0] == '-d' and args[1].startswith('--extract-certificates'):
                extract(args[1:], app / apple.LIBUSB)
            return SimpleNamespace(stdout=plistlib.dumps(claims) if '--xml' in args else display)

        native = SimpleNamespace(scratch=self.work, run=Mock(side_effect=native_run))
        handoff.verify_signatures(app, [apple.LIBUSB], native,
                                  {'leaf_sha256': leaf, 'profile_sha256': profile}, claims)
        native.run.assert_any_call('codesign', *usb)
        native.run.assert_any_call('codesign', *deep)

        def command(stage, argv, **kwargs):
            if stage == 'extract-verified-dalimaster-certificate':
                extract(argv[2:], app)
            elif stage == 'archive-sealed-guest-app':
                argv[-1].write_bytes(b'archive')
            elif '--xml' in argv:
                return plistlib.dumps(claims)
            elif '-archs' in argv:
                return b'arm64'
            return display

        run = SimpleNamespace(work=self.work, command=Mock(side_effect=command), event=Mock())
        adapter = guest.ParallelsDaliMaster(run)
        adapter.group, adapter.profile_digest, adapter.certificate = group, profile, leaf
        adapter.remote, adapter.copy = Mock(), Mock()
        adapter.install(app)
        run.command.assert_any_call('verify-final-developer-id-host', ['/usr/bin/codesign', *deep])
        run.command.assert_any_call('verify-same-team-bundled-libusb', ['/usr/bin/codesign', *usb])
        self.assertEqual(adapter.remote.call_args.args[4], apple.DEVELOPER_ID)

    def test_native_diagnostics_only_emit_fixed_stages_and_categories(self):
        native = handoff.NativeTools(self.work)
        cases = [
            (('--sign', IDENTITY), b'the timestamp service is not available.', 'sign nested, timestamp service unavailable'),
            (('--sign', IDENTITY, '--entitlements', '/secret'), b'User interaction is not allowed.',
             'sign app, keychain interaction unavailable'),
            (('--verify',), b'a sealed resource is missing or invalid', 'verify, invalid resource'),
            (('-d',), b'errSecInternalComponent', 'inspect, errSecInternalComponent'),
            (('--verify', '--test-requirement', apple.DEVELOPER_ID), b'unknown', 'verify, unknown'),
            (('-d', '--extract-certificates=/secret'), b'unknown', 'inspect, unknown'),
            (('--verify',), b'category=missing identity', 'verify, unknown'),
            (('--verify',), b'Apple codesign command failed (sign app, invalid bundle)', 'verify, unknown'),
            (('--verify',), b'unknown secret\xff', 'verify, unknown'),
        ]
        for args, diagnostic, expected in cases:
            with self.subTest(expected=expected), patch.object(handoff.subprocess, 'run') as run:
                merged = args != ('-d',)
                output = b'secret token\n/private/path: ' + diagnostic + b'\n'
                run.return_value = SimpleNamespace(returncode=1, stdout=output if merged else b'secret plist',
                                                   stderr=None if merged else output)
                with self.assertRaises(handoff.SigningError) as caught:
                    native.run('codesign', *args, '/private/path', merge_stderr=merged)
                self.assertEqual(str(caught.exception), f'Apple codesign command failed ({expected})')
        with patch.object(handoff.subprocess, 'run') as run:
            run.return_value = SimpleNamespace(returncode=1, stdout=b'secret: errSecInternalComponent')
            with self.assertRaisesRegex(handoff.SigningError, '^Apple security command failed$'):
                native.run('security', 'find-identity')
            self.assertIs(native.run('codesign', '--remove-signature', '/secret', check=False), run.return_value)

    def test_codesign_failure_reaches_cli_and_blocks_claimed_slot(self):
        work = self.work / 'failed-slot'
        argv = ['--guest', 'builder@10.0.0.1', '--known-hosts', 'hosts', '--ssh-key', 'key',
                '--guest-work-dir', '/guest', '--session', SESSION, '--slot', 'release', '--work-dir', str(work),
                '--profile', 'profile', '--identity', IDENTITY, '--entitlements', 'entitlements',
                '--approval', 'approval', '--approval-sha256', DIGEST]
        approval = {'code': {}, 'toolchain_id': 'sha256:' + DIGEST,
                    **dict.fromkeys(handoff._APPROVAL_DIGESTS, DIGEST)}

        def fail_after_claim(args, approval, transport, scratch, request):
            handoff.atomic_file(handoff.slot_claim(args), b'{}', sync=True)
            handoff.NativeTools(scratch).run('codesign', '--sign', IDENTITY, '/private/path')

        with patch.object(handoff, 'host_work_path', side_effect=lambda path: path), \
             patch.object(handoff, 'load_approval', return_value=approval), \
             patch.object(handoff, 'PinnedSftp', return_value=SimpleNamespace(binding={})), \
             patch.object(handoff, 'transfer_request') as transfer, \
             patch.object(handoff, 'perform_slot', side_effect=fail_after_claim), \
             patch.object(handoff.subprocess, 'run') as run, patch.object(os, 'umask'), \
             patch.object(handoff.sys, 'stderr', new_callable=io.StringIO) as errors:
            run.return_value = SimpleNamespace(returncode=1, stdout=f'{IDENTITY}: no identity found\n'.encode())
            self.assertEqual(handoff.main(argv), 1)
            self.assertEqual(errors.getvalue(),
                             'p4-apple-host-sign: Apple codesign command failed (sign nested, missing identity)\n')
            self.assertEqual(json.loads((work / 'failed.json').read_bytes()),
                             {'v': 1, 'session': SESSION, 'slot': 'release'})
            self.assertTrue((work / 'release.claim.json').is_file())
            self.assertFalse((work / 'release.json').exists())
            self.assertEqual(handoff.main(argv), 1)
            self.assertIn('session already failed', errors.getvalue())
            transfer.assert_called_once()
            run.assert_called_once()

    def test_retry_reuses_unchanged_output_and_rejects_collision(self):
        staging = self.work / handoff.SIGNED
        staging.write_bytes(b'sealed')
        response = {'v': 1, 'session': SESSION, 'slot': 'release', 'input_sha256': DIGEST,
                    'signed_size': 6, 'signed_zip_sha256': apple.sha256(staging),
                    'profile_sha256': PROFILE, 'leaf_sha256': LEAF}
        complete = doc(self.work / handoff.COMPLETE, response)
        transport = Mock()
        transport.get.side_effect = lambda name, **kwargs: staging if name == handoff.SIGNED else None
        transport.put.side_effect = [handoff.SigningError('lost ZIP response'), None]
        handoff.publish_result(transport, staging, complete, response)
        self.assertEqual([call.args for call in transport.put.call_args_list],
                         [(staging, handoff.SIGNED), (complete, handoff.COMPLETE)])
        staging.write_bytes(b'forged')
        transport.put.reset_mock(side_effect=True)
        transport.put.side_effect = handoff.SigningError('slot collision')
        with self.assertRaisesRegex(handoff.SigningError, 'declared size or digest'):
            handoff.publish_result(transport, staging, complete, response)

    def test_unfinished_slot_claim_cannot_reach_transport_or_signing_on_retry(self):
        args = SimpleNamespace(work_dir=self.work / 'claim-test', slot='release', session=SESSION,
                               identity=IDENTITY, timeout=10, guest='builder@10.0.0.1',
                               approval=self.work / 'approval.json', approval_sha256=DIGEST)
        approval = {'code': {}, 'toolchain_id': 'sha256:' + DIGEST,
                    **dict.fromkeys(handoff._APPROVAL_DIGESTS, DIGEST)}

        def leave_claim(*_):
            handoff.atomic_file(handoff.slot_claim(args), handoff.canonical_json({
                'v': 1, 'session': SESSION, 'slot': 'release', 'approval_sha256': DIGEST, 'input_sha256': LEAF,
            }), sync=True)

        with patch.object(handoff, 'host_work_path', side_effect=lambda path: path), \
             patch.object(handoff, 'load_approval', return_value=approval), \
             patch.object(handoff, 'PinnedSftp', return_value=SimpleNamespace(binding={})), \
             patch.object(handoff, 'transfer_request') as transfer, \
             patch.object(handoff, 'perform_slot', side_effect=leave_claim) as perform:
            handoff.execute(args)
            transfer.reset_mock()
            perform.reset_mock()
            with self.assertRaisesRegex(handoff.SigningError, 'claimed without a completed receipt'):
                handoff.execute(args)
            transfer.assert_not_called()
            perform.assert_not_called()
        self.assertTrue((args.work_dir / 'failed.json').is_file())

    def test_external_release_has_two_identical_finalize_bindings_with_independent_approval(self):
        work = self.work
        staged = {'id': 4, 'selection_protocol': 3, 'version': lifecycle.VERSION,
                  'platforms': {'macos': {'status': 'draft'}}, 'platform_statuses': {}}
        active = {**staged, 'platforms': {'macos': {'status': 'active'}},
                  'platform_statuses': {'macos': 'active'}}
        run = lifecycle.Lifecycle.__new__(lifecycle.Lifecycle)
        run.work = work
        run.project = work / 'project'
        run.platform = 'macos'
        run.app_route = '/app'
        run.receipt = {'dalimaster': {}}
        run.apple = Mock()
        run.apple.native_source_snapshot.return_value = run.apple.source_snapshot
        run.api = Mock()
        run.api.send.side_effect = [{'releases': [release]} for release in (staged, staged, active)]
        run.read_authority = Mock()
        run.verify_packaged_yaml = Mock()
        operations = []

        def cli(step, *args):
            operations.append((step, args))
            if step == 'stock-prepare-external-host-approval':
                doc(work / 'release-approval/final-hosts.json', {'macos': str(run.distribution)})

        def exchange(slot, unsigned, destination, verifier):
            operations.append(('sign', slot))
            policy = destination / apple.PACKAGED_YAML
            policy.parent.mkdir(parents=True)
            policy.write_bytes(b'compiled')
            return {'libusb_arm64_cdhash': 'usb-code'}

        run.cli_run = cli
        run.apple.external_signing.exchange.side_effect = exchange
        run.authority_sign = lambda *args, **kwargs: operations.append(('approve', kwargs['draft']))
        run.release()
        self.assertEqual(run.api.send.call_count, 3)
        self.assertIn('--stage-only', operations[0][1])
        self.assertIn('--no-codesign', operations[0][1])
        self.assertEqual(operations[1], ('sign', 'release'))
        self.assertEqual(operations[3], ('approve', True))
        self.assertEqual(operations[2][1], operations[4][1][:-2])
        self.assertEqual(operations[4][1][-2], '--authority-envelope')
        self.assertIn('macos=' + str(run.distribution), operations[2][1])

    def test_guest_public_profile_preflight_does_not_query_the_host_identity(self):
        profile = self.work / 'profile'
        original = b'public cms profile'
        profile.write_bytes(original)
        leaf = b'profile certificate'
        identity = hashlib.sha1(leaf).hexdigest().upper()
        current = datetime.now(timezone.utc).replace(tzinfo=None)
        claims = {
            'Entitlements': {'com.apple.application-identifier': apple.TEAM + '.' + apple.BUNDLE_ID},
            'Platform': ['OSX'], 'TeamIdentifier': [apple.TEAM], 'ProvisionsAllDevices': True,
            'CreationDate': current - timedelta(days=1), 'ExpirationDate': current + timedelta(days=1),
            'DeveloperCertificates': [leaf], 'UUID': 'a1b2c3d4-0123-4567-89ab-0123456789cd',
        }

        def cms_decode(*args, **kwargs):
            profile.write_bytes(b'replaced path')
            return plistlib.dumps(claims)

        run = SimpleNamespace(work=self.work, args=SimpleNamespace(
            apple_isolated_user='p4builder', apple_identity=identity, dalimaster_source=self.work / 'source',
            apple_profile=profile, apple_profile_sha256=apple.sha256(profile),
            apple_leaf_sha256=hashlib.sha256(leaf).hexdigest(), apple_signing_session=SESSION,
            local_scope=self.work / 'scope.json', preflight_only=True,
        ), receipt={}, command=Mock(side_effect=cms_decode))
        host = apple.DaliMaster(run)
        host.preflight_runtime = Mock(return_value={'uid': 502})
        with patch.object(apple.platform, 'system', return_value='Darwin'), \
             patch.object(apple.platform, 'machine', return_value='arm64'), \
             patch.object(apple.os, 'getgroups', return_value=[20]), patch.object(apple.os, 'getgid', return_value=20), \
             patch.object(apple, 'clean_source', return_value=[]):
            host.preflight()
            self.assertEqual(run.receipt['host']['uid'], 502)
            self.assertEqual(run.command.call_count, 1)
            self.assertEqual(run.command.call_args.args[1][:3], ['/usr/bin/openssl', 'smime', '-verify'])
            self.assertNotIn(profile, run.command.call_args.args[1])
            self.assertEqual(run.command.call_args.kwargs['input'], original)
            self.assertEqual(run.receipt['dalimaster']['provisioning_profile_sha256'],
                             hashlib.sha256(original).hexdigest())
            profile.write_bytes(original)
            run.command = Mock(return_value=plistlib.dumps({**claims, 'TeamIdentifier': [apple.TEAM, 'OTHERS']}))
            with self.assertRaises(apple.AppleInputError):
                host.preflight()
            run.args.apple_signing_session = None
            run.command = Mock(side_effect=[
                f'  1) {identity} "Developer ID Application: Fixture ({apple.TEAM})"\n'.encode(),
                plistlib.dumps(claims),
            ])
            host.preflight()
            self.assertIn('find-identity', run.command.call_args_list[0].args[1])
            self.assertIsNone(host.external_signing)


if __name__ == '__main__':
    unittest.main()

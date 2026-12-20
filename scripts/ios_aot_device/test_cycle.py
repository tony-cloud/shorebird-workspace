from datetime import datetime, timedelta, timezone
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

if __package__:
    from . import cycle
else:
    import cycle

lan = cycle.lan
p4 = cycle.p4


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.state = dict(variant='build', install_id='x' * 24, client_id_hash='a' * 64,
                          patches={name: dict(linked_entries=7) for name in cycle.VARIANTS.values()},
                          launches={})
        self.result = dict(variant='build', run=str(uuid.uuid4()), install_id='x' * 24, client_id_hash='a' * 64,
                           action='probe', kernel_tag=1, chip_weight=3)
        self.update(1)

    def update(self, number, *, unavailable=False):
        accepted = str(number) if number else None
        boot = 0 if unavailable else number
        current = dict(digest='grant', patch_number=str(boot) if boot else None)
        reason = 'content_unavailable' if unavailable else ('ready' if number else 'selected_base')
        self.result.update(running=boot, next=boot, activation=None if not boot else dict(
            patch_number=boot, linked_entries=7, selection_id=82, main_succeeded=True),
            selection=dict(version=3, generation='1', epoch='2', grant_sha256='grant', patch_number=accepted,
                           current=current, next_boot=current.copy(), restart_required=False, next_reason=reason))
        self.grant = dict(generation='1', descriptor=dict(epoch='2', target=dict(patch_number=accepted))), 'grant'

    def verify(self, number, **kwargs):
        cycle.verify_observation(self.state, self.result, number, number, self.grant, **kwargs)

    def test_p0_requires_loaded_linked_code_despite_identical_results(self):
        self.verify(1)
        active = self.result['activation']
        for key, bad in (('patch_number', 2), ('main_succeeded', False), ('selection_id', 0),
                         ('linked_entries', 0), ('linked_entries', 8)):
            with self.subTest(key=key), patch.dict(active, {key: bad}), self.assertRaises(p4.LifecycleError):
                self.verify(1)
        self.result['activation'] = None
        with self.assertRaisesRegex(p4.LifecycleError, 'mixed-mode'):
            self.verify(1)
        self.update(0)
        self.verify(0)

    def test_distinct_patches_require_independent_source_effects(self):
        for number, pair in ((2, (2, 3)), (3, (1, 4))):
            self.update(number)
            with self.assertRaisesRegex(p4.LifecycleError, 'Dart'):
                self.verify(number)
            self.result['kernel_tag'], self.result['chip_weight'] = pair
            self.verify(number)

    def test_reject_stale_grants_build_install_and_launch_ids(self):
        for key in ('install_id', 'client_id_hash', 'variant', 'next', 'running'):
            with self.subTest(key=key), patch.dict(self.result, {key: 'other'}), self.assertRaises(p4.LifecycleError):
                self.verify(1)
        status = self.result['selection']
        for key in ('generation', 'epoch', 'grant_sha256', 'patch_number', 'version', 'restart_required'):
            with self.subTest(key=key), patch.dict(status, {key: 'other'}), self.assertRaises(p4.LifecycleError):
                self.verify(1)
        for snapshot in ('current', 'next_boot'):
            with patch.dict(status[snapshot], digest='other'), self.assertRaises(p4.LifecycleError):
                self.verify(1)
        self.state['launches']['old'] = {'run': self.result['run']}
        with self.assertRaisesRegex(p4.LifecycleError, 'Repeated'):
            self.verify(1)

    def test_tamper_needs_accepted_grant_but_unavailable_content(self):
        self.update(4, unavailable=True)
        self.verify(0, tamper=True)
        self.result['selection']['next_reason'] = 'selected_base'
        with self.assertRaisesRegex(p4.LifecycleError, 'Modified transport'):
            self.verify(0, tamper=True)

    def test_invalid_frames_never_become_samples(self):
        self.result.update(action='sample', frames=dict(resumed=False))
        with self.assertRaisesRegex(ValueError, 'foreground'):
            self.verify(1)

    def test_authentication_rejects_stale_and_duplicate_receipts(self):
        launch = lan.Launch('V0_run1', 'sample')
        auth = 'Bearer ' + launch.token
        self.assertEqual(launch.receive('/bench/action', 'Bearer other', {})[0], 403)
        status, request = launch.receive('/bench/action', auth, {})
        self.assertEqual(status, 200)
        receipt = dict(label='V0_run1', result=dict(action='sample', run='wrong'))
        self.assertEqual(launch.receive('/bench/result', auth, receipt)[0], 400)
        self.assertFalse(launch.ready.is_set())
        receipt['result']['run'] = request['run']
        self.assertEqual(launch.receive('/bench/result', auth, receipt)[0], 200)
        self.assertTrue(launch.ready.is_set())
        self.assertEqual(launch.receive('/bench/result', auth, receipt)[0], 403)
        self.assertNotIn(launch.token, p4.display_argv(['launch', '--bench-token', launch.token]))

    def test_lan_scope_and_isolated_root(self):
        host = '192.168.12.34'
        for invalid in ('0.0.0.0', '8.8.8.8', '127.0.0.1', 'example.org'):
            with self.assertRaises(ValueError):
                lan.address(invalid)
        with tempfile.TemporaryDirectory() as tmp:
            paths = lan.issue_tls(Path(tmp), host)
            original = paths['update-ca.der'].read_bytes()
            second = lan.issue_tls(Path(tmp), host)
            self.assertNotEqual(original, second['update-ca.der'].read_bytes())
            self.assertEqual(set(paths), {'ip-leaf.pem', 'ip-leaf-key.pem', 'update-ca.der', 'update-ca.pem'})

    def test_admin_unreachable_from_device(self):
        handler = lan.DeviceProxy.__new__(lan.DeviceProxy)
        handler.client_address = ('192.168.12.15', 5000)
        handler.path = '/api/v1/organizations'
        handler.server = Mock(server_address=('192.168.12.34', 4011), offline=False)
        handler.send_bytes = Mock()
        with patch.object(p4.Proxy, 'forward') as forward:
            handler.forward()
            forward.assert_not_called()
            handler.send_bytes.assert_called_with(403, b'{}')
            handler.path = p4.CHECK
            handler.forward()
            forward.assert_called_once()
            handler.server.offline = True
            handler.forward()
            forward.assert_called_once()

    def test_mutation_only_on_selected_transport_and_preserves_length(self):
        body = b'encrypted transport'
        handler = lan.DeviceProxy.__new__(lan.DeviceProxy)
        for delivery, fault in ((False, 'corrupt-delivery'), (True, None), (True, 'corrupt-delivery')):
            response = io.BytesIO(body)
            response.status = 200
            response.getheader = Mock(return_value=str(len(body)))
            handler.wfile = io.BytesIO()
            traffic = p4.DeviceTraffic(fault)
            handler.stream_response(response, traffic, delivery)
            altered = handler.wfile.getvalue()
            self.assertEqual(len(body), len(altered))
            if delivery and fault:
                self.assertNotEqual(body, altered)
                self.assertEqual(traffic.corruption['original'], hashlib.sha256(body).hexdigest())
                self.assertEqual(traffic.corruption['altered'], hashlib.sha256(altered).hexdigest())
            else:
                self.assertEqual(body, altered)

    def test_patch_edits_do_not_accumulate(self):
        base = (cycle.BENCH / 'lib/kernel.dart').read_text()
        self.assertEqual(cycle.edit(base, 1), base)
        self.assertEqual(cycle.edit(base, 2), base.replace('return 1; // KERNEL_TAG', 'return 2; // KERNEL_TAG'))
        self.assertEqual(cycle.edit(base, 3), base.replace('weight => 3', 'weight => 4'))
        self.assertIn('return 4; // KERNEL_TAG', cycle.edit(base, 4))

    def test_profile_matches_local_distribution_identity_and_device(self):
        state = dict(team='A1B2C3D4E5', bundle='org.example.test', device='enrolled')
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        profile = dict(TeamIdentifier=[state['team']], Platform=['iOS'], ProvisionedDevices=['enrolled'],
                       CreationDate=now - timedelta(days=1), ExpirationDate=now + timedelta(days=1),
                       Entitlements={'application-identifier': 'X1X2X3X4X5.org.example.test'},
                       ApplicationIdentifierPrefix=['X1X2X3X4X5'], UUID=str(uuid.uuid4()).upper(),
                       DeveloperCertificates=[b'certificate'])
        signer = hashlib.sha1(b'certificate').hexdigest().upper()
        identities = f'  1) {signer} "Apple Distribution: Test"'
        options = cycle.manual_options(state, profile, identities)
        self.assertEqual(options['signingCertificate'], signer)
        self.assertEqual(options['provisioningProfiles'][state['bundle']], profile['UUID'])
        with self.assertRaises(p4.LifecycleError):
            cycle.manual_options(state, profile, identities.replace('Distribution', 'Development'))
        with self.assertRaises(p4.LifecycleError):
            cycle.manual_options(dict(state, device='other'), profile, identities)

    def test_install_only_approved_ipa(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = dict(device='device')
            run = cycle.Cycle.__new__(cycle.Cycle)
            run.work, run.state, run.command = root, state, Mock()
            ipa = root / 'published.ipa'
            ipa.write_bytes(b'approved')
            state['ipa_sha256'] = cycle.digest(ipa)
            ipa.write_bytes(b'other')
            with self.assertRaises(p4.LifecycleError):
                run.install()
            run.command.assert_not_called()
            ipa.write_bytes(b'approved')
            run.install()
            self.assertEqual(run.command.call_args.args[1][-1], ipa)

    def test_recover_incomplete_draft_and_preserve_completed_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            row = dict(version=p4.VERSION, selection_protocol=3)
            self.assertTrue(cycle.needs_release([row], work))
            row['platforms'] = {'ios': {'status': 'draft'}}
            self.assertTrue(cycle.needs_release([row], work))
            (work / 'release-approval').mkdir()
            (work / 'release-approval/final-hosts.json').write_text('{}')
            self.assertFalse(cycle.needs_release([row], work))
            row['platforms']['ios']['status'] = 'active'
            self.assertFalse(cycle.needs_release([row], work))
            row['selection_protocol'] = 2
            with self.assertRaises(p4.LifecycleError):
                cycle.needs_release([row], work)

    def test_retry_uses_original_request_and_rejects_changed_installation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(p4.Api, 'send') as send:
            work = Path(tmp)
            api = cycle.FixtureApi(work, 443, None)
            route = '/release/installation-bindings/client'
            api.send('PUT', route, dict(request_id='first', public_key='key'))
            again = cycle.FixtureApi(work, 443, None)
            again.send('PUT', route, dict(request_id='retry', public_key='key'))
            self.assertEqual(send.call_args.args[2]['request_id'], 'first')
            with self.assertRaises(p4.LifecycleError):
                again.send('PUT', route, dict(request_id='retry', public_key='different'))
            self.assertEqual(send.call_count, 2)

    def test_resumed_state_cannot_replace_operator_pins(self):
        args = cycle.argparse.Namespace(cli=Path('/mount/shorebird'), managed_install=Path('/mount/id/root'),
                                       cli_sha256='a' * 64, cli_requirement='approved')
        state = dict(inputs=dict(cli=str(args.cli), managed_install=str(args.managed_install)),
                     cli_sha256=args.cli_sha256, cli_requirement=args.cli_requirement)
        cycle.verify_resume_pins(args, state)
        for field in ('cli', 'managed_install', 'cli_sha256', 'cli_requirement'):
            modified = dict(vars(args), **{field: 'different'})
            with self.subTest(field=field), self.assertRaisesRegex(p4.LifecycleError, 'Operator pins'):
                cycle.verify_resume_pins(cycle.argparse.Namespace(**modified), state)

    def test_launcher_failure_stops_cli_flutter_and_independent_verifier(self):
        run = cycle.Cycle.__new__(cycle.Cycle)
        run.cli = Path('/mount/shorebird')
        run.publisher = Mock()
        run.publisher.executable.side_effect = ValueError('signature changed')
        with patch.object(p4.Lifecycle, 'command') as command:
            for label, argv in [('release', [run.cli, 'release', 'ios']),
                                ('flutter', [run.cli, '--flutter', 'pub', 'get']),
                                ('independent-update-authority-approval', ['python3', 'issue'])]:
                with self.assertRaisesRegex(ValueError, 'signature changed'):
                    run.command(label, argv)
            command.assert_not_called()

    def test_resume_skips_completed_phases_and_observations(self):
        run = cycle.Cycle.__new__(cycle.Cycle)
        run.state = dict(completed=['release', 'install', 'V0'], launches={'done': {}})
        run.restore, run.save, run.phase_run = Mock(), Mock(), Mock()
        run.run('P0')
        run.phase_run.assert_called_once_with('P0')
        run.launch('done', 'sample', 1)

    def test_no_reinstall_after_uncertain_device_command(self):
        run = cycle.Cycle.__new__(cycle.Cycle)
        with tempfile.TemporaryDirectory() as tmp:
            run.work = Path(tmp)
            ipa = run.work / 'published.ipa'
            ipa.write_bytes(b'unchanged')
            run.state = dict(ipa_sha256=cycle.digest(ipa), device='device')
            run.command = Mock(side_effect=p4.LifecycleError('launch interrupted'))
            with self.assertRaisesRegex(p4.LifecycleError, 'interrupted'):
                run.install()
            with self.assertRaisesRegex(p4.LifecycleError, 'uncertain'):
                run.install()
            self.assertEqual(run.command.call_count, 1)


if __name__ == '__main__':
    unittest.main()

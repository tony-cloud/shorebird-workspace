from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import io
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid
import zipfile

if __package__:
    from . import cycle
else:
    import cycle

lan = cycle.lan
p4 = cycle.p4


class IssuerDependencyTests(unittest.TestCase):
    def test_uses_resolved_issuer_python_and_filtered_environment(self):
        run = cycle.Cycle.__new__(cycle.Cycle)
        run.verifier_env = {'HOME': '/fixture'}
        run.command = Mock()
        run.check_issuer_dependencies()
        args, kwargs = run.command.call_args
        self.assertEqual(args[1][:2], [p4.PYTHON, '-c'])
        self.assertIn('import yaml', args[1][2])
        self.assertIn('cryptography.hazmat', args[1][2])
        self.assertIs(kwargs['env'], run.verifier_env)
        self.assertEqual(kwargs['cwd'], cycle.SCRIPTS)

    def test_failed_probe_stops_prepare_before_saving_cycle(self):
        run = cycle.Cycle.__new__(cycle.Cycle)
        run.command = Mock(side_effect=[b'revision', p4.LifecycleError('issuer-dependencies exited 1')])
        run.prepare_service_inputs = Mock()
        run.private_inputs = []
        run.verifier_env = {}
        run.bootstrap_service = Mock()
        run.save = Mock()
        with self.assertRaisesRegex(p4.LifecycleError, 'PyYAML and cryptography.*venv --copies'):
            run.prepare({})
        run.bootstrap_service.assert_called_once()
        run.save.assert_not_called()


class IdentityAuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / 'install'
        self.transfer = Path(temp.name) / 'transfer'
        self.archive = self.transfer / cycle.direct.installer.SOURCES
        self.archive.parent.mkdir(parents=True)
        self.overlay = cycle.direct.signed_ios_overlay
        self.identity = 'C' * 40
        self.selected = dict(cli_revision='a' * 40, flutter_revision='b' * 40)
        policy = b'require signed IPA'
        self.enterContext(patch.object(self.overlay, 'SIGNED_RELEASE_SHA256', p4.wire.H(policy)))
        files = {}
        with zipfile.ZipFile(self.archive, 'w') as archive:
            for name in self.overlay.IDENTITY_FILES:
                argv = self.overlay._ARGV[Path(name).suffix][1]
                original = b'/usr/bin/codesign ' + argv + b'\n' + self.overlay.IDENTITY_TOKEN
                archive.writestr(name, original)
                bound = original.replace(self.overlay.IDENTITY_TOKEN, self.identity.encode())
                self.install(name, bound)
                files[name] = dict(old_sha256=p4.wire.H(original), new_sha256=p4.wire.H(bound))
            archive.writestr(self.overlay.RELEASER, policy)
            self.install(self.overlay.RELEASER, policy)
        self.pin = p4.wire.H(self.archive.read_bytes())
        self.catalog = dict(artifacts=[dict(path=cycle.direct.installer.SOURCES,
                                            size=self.archive.stat().st_size, sha256=self.pin)])
        self.audit = dict(schema_version=2, kind='identity-only', bootstrap_sources_sha256=self.pin,
                          files=files, **self.selected)

    def install(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def verify(self, **changes):
        record = dict(schema_version=1, overlay=self.audit,
                      overlay_sha256=p4.wire.H(p4.catalog.canonical_json(self.audit)))
        record.update(changes)
        return cycle.direct.verify_identity_audit(self.root, self.transfer, self.selected,
                                                  self.catalog, self.identity, record)

    def test_exact_identity_binding_and_canonical_digest(self):
        self.assertEqual(self.verify(), self.pin)
        with self.assertRaisesRegex(p4.LifecycleError, 'audit digest'):
            self.verify(overlay_sha256='0' * 64)
        self.identity = 'D' * 40
        with self.assertRaisesRegex(p4.LifecycleError, 'approved sources'):
            self.verify()

    def test_r2_binding_requires_approved_target_and_rejects_identity_only_downgrade(self):
        with zipfile.ZipFile(self.archive) as archive:
            sources = {name: archive.read(name) for name in archive.namelist()}
        current = sources[self.overlay.RELEASER]
        sources[self.overlay.RELEASER] = b'R2 signed IPA'
        preimages = {}
        for name in self.overlay.IDENTITY_FILES:
            legacy, inline = self.overlay._ARGV[Path(name).suffix]
            sources[name] = sources[name].replace(inline, legacy)
            preimages[name] = p4.wire.H(sources[name])
        changes = {}
        for name, (_, _, edits) in self.overlay._r2_changes().items():
            sources[name] = b''.join(original for original, _ in edits)
            fixed = b''.join(bound for _, bound in edits)
            changes[name] = (p4.wire.H(sources[name]), p4.wire.H(fixed), edits)
        with zipfile.ZipFile(self.archive, 'w') as archive:
            for name, data in sources.items():
                self.install(name, data)
                archive.writestr(name, data)
        self.pin = p4.wire.H(self.archive.read_bytes())
        self.catalog['artifacts'][0].update(size=self.archive.stat().st_size, sha256=self.pin)
        with (patch.multiple(self.overlay, _R2_ARCHIVE=self.pin, _R2_PREIMAGES=preimages,
                             _R2_RELEASE_SHA256=p4.wire.H(sources[self.overlay.RELEASER])),
              patch.object(self.overlay, '_r2_changes', return_value=changes)):
            self.audit = self.overlay.apply(self.root, self.archive, self.pin, self.selected,
                                            self.catalog, self.identity)
            self.assertEqual(self.verify(), self.pin)
            with patch.dict(self.audit, schema_version=2, kind='identity-only'), self.assertRaises(p4.LifecycleError):
                self.verify()
            for target in (self.overlay.R2_TARGET, self.overlay.R2_PROVIDER):
                with patch.dict(self.audit['files']), self.assertRaises(p4.LifecycleError):
                    del self.audit['files'][target]
                    self.verify()
                self.install(target, b'altered')
                with self.assertRaisesRegex(p4.LifecycleError, 'Installed signed iOS source'):
                    self.verify()
                self.install(target, b''.join(bound for _, bound in changes[target][2]))
            self.install(self.overlay.RELEASER, current)
            with self.assertRaisesRegex(p4.LifecycleError, 'Installed signed iOS source'):
                self.verify()
            self.install(self.overlay.RELEASER, sources[self.overlay.RELEASER])
        with self.assertRaises(p4.LifecycleError):
            self.verify()

    def test_recomputed_digest_cannot_change_schema_revisions_or_sources(self):
        for key, value in (('schema_version', 1), ('kind', 'overlay'), ('extra', 'unknown'),
                           ('bootstrap_sources_sha256', '0' * 64), ('cli_revision', '0' * 40),
                           ('flutter_revision', '0' * 40)):
            with self.subTest(key=key), patch.dict(self.audit, {key: value}), self.assertRaises(p4.LifecycleError):
                self.verify()
        files = self.audit['files']
        name = self.overlay.IDENTITY_FILES[0]
        for key in ('old_sha256', 'new_sha256'):
            with self.subTest(key=key), patch.dict(files[name], {key: '0' * 64}), self.assertRaises(p4.LifecycleError):
                self.verify()
        with patch.dict(files), self.assertRaises(p4.LifecycleError):
            files['substitute'] = files.pop(name)
            self.verify()

    def test_archive_bytes_must_match_signed_catalog(self):
        data = self.archive.read_bytes()
        self.archive.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        with self.assertRaisesRegex(self.overlay.OverlayError, 'SHA-256'):
            self.verify()

    def test_installed_identity_and_distribution_policy_must_match_archive(self):
        for name in (*self.overlay.IDENTITY_FILES, self.overlay.RELEASER):
            path = self.root / name
            original = path.read_bytes()
            path.write_bytes(b'changed')
            with self.subTest(name=name), self.assertRaisesRegex(p4.LifecycleError, 'Installed signed iOS source'):
                self.verify()
            path.write_bytes(original)


class BuildDiagnosticTests(unittest.TestCase):
    def test_framework_copy_failures_do_not_record_tool_output(self):
        for message in (b'Failed to make the copied Flutter.framework writable: /private/sentinel',
                        b'Failed to copy framework (exit 23:\nrsync: /private/sentinel\n---\nsecret'):
            with self.subTest(message=message):
                self.assertEqual(p4.build_findings(message),
                                 {'categories': ['flutter-framework-copy'], 'locations': []})

    def test_failed_release_keeps_only_opted_in_categories_and_checks_the_launcher(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(p4.provision.Store, 'open'), \
                patch.object(cycle.direct, 'Publisher') as publisher:
            work = Path(tmp)
            state = dict(inputs={name: tmp for name in cycle.INPUTS}, timeout=10, receipt={}, patches={})
            publisher.return_value.executable.return_value = p4.PYTHON
            publisher.return_value.pin = publisher.return_value.bundle = b'test'
            app = work / 'app'
            app.mkdir()
            (app / 'release').write_text(
                "import sys\n"
                "print('Failed to codesign /private/sentinel/Flutter.framework/Flutter with identity -.\\n"
                "Flutter.framework/Flutter: Permission denied', file=sys.stderr)\n"
                "print('Failed to build IPA. Authorization: Bearer sentinel')\n"
                "sys.exit(70)\n")
            report = work / 'build-diagnostics.json'
            for options in ({}, {'build_diagnostics': True}):
                run = cycle.Cycle(work, state, resume=True, **options)
                run.cli_env = run.env
                publisher.return_value.executable.reset_mock()
                with self.assertRaisesRegex(p4.LifecycleError, 'stock-release exited 70'):
                    run.cli_run('stock-release', 'release', 'ios', '--codesign', '--dart-define=KEY=sentinel')
                publisher.return_value.executable.assert_called_once_with()
                self.assertNotIn('sentinel', run.log.read_text())
                self.assertEqual(report.exists(), bool(options))
            self.assertEqual(report.stat().st_mode & 0o777, 0o600)
            self.assertEqual(p4.json_file(report), {
                'operation': 'release', 'exit_code': 70,
                'stdout': {'categories': ['ios-archive'], 'locations': []},
                'stderr': {'categories': ['permission-denied', 'apple-signing', 'flutter-framework-copy'],
                           'locations': []},
            })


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
        for number, pair in ((2, (2, 3)), (3, (1, 4)), (4, (4, 3))):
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

    def recovery_fixture(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        run = cycle.Cycle.__new__(cycle.Cycle)
        run.work = Path(temp.name)
        (run.work / 'transitions').mkdir()
        self.update(4, unavailable=True)
        path = run.work / 'transitions/tamper_boot.json'
        cycle.write(path, self.result)
        self.state['launches']['tamper_boot'] = dict(
            run=self.result['run'], result_sha256=cycle.digest(path), grant_sha256='grant')
        self.state.update(assignments={'tamper': 'grant'}, current_grant=self.grant,
                          completed=[phase for phase in cycle.PHASES if phase != 'recovery'])
        run.state, run.current_grant = self.state, self.grant
        run.restore, run.rollback, run.summarize = Mock(), Mock(), Mock()
        return run, path

    def test_recovery_rejects_changed_receipt_quarantine_and_reassignment_before_launch(self):
        run, path = self.recovery_fixture()
        run.launch = Mock()
        self.result['selection']['next_reason'] = 'quarantined'
        cycle.write(path, self.result)
        with self.assertRaisesRegex(p4.LifecycleError, 'Observation changed'):
            run.recovery()
        self.state['launches']['tamper_boot']['result_sha256'] = cycle.digest(path)
        with self.assertRaisesRegex(p4.LifecycleError, 'quarantined'):
            run.recovery()
        self.result['selection']['next_reason'] = 'content_unavailable'
        cycle.write(path, self.result)
        self.state['launches']['tamper_boot']['result_sha256'] = cycle.digest(path)
        run.current_grant = self.grant[0], 'replaced'
        with self.assertRaisesRegex(p4.LifecycleError, 'original tamper grant'):
            run.recovery()
        run.launch.assert_not_called()
        run.rollback.assert_not_called()

    def test_recovery_resumes_after_removal_and_refreshes_old_summary(self):
        run, _ = self.recovery_fixture()
        events = []

        def launch(label, action, boot, target=None):
            if label in run.state['launches']:
                return
            if label == 'recovery_base' and 'interrupted' not in events:
                events.append('interrupted')
                raise InterruptedError
            events.append((label, action, boot, target))
            if label == 'recovery_remove':
                run.current_grant = {}, 'base'
            run.state['current_grant'] = run.current_grant
            run.state['launches'][label] = dict(grant_sha256=run.current_grant[1])
            run.save()

        run.launch = launch
        run.rollback.side_effect = lambda number: events.append(('rollback', number))
        with self.assertRaises(InterruptedError):
            run.run('summary')
        run.state = p4.json_file(run.work / 'cycle.json')
        run.current_grant = tuple(run.state['current_grant'])
        self.assertNotIn('summary', run.state['completed'])
        run.run('summary')
        run.run('summary')
        self.assertEqual(events, [
            ('recovery_download', 'check', 0, 4), ('recovery_boot', 'probe', 4, None),
            ('rollback', 4), ('recovery_remove', 'check', 4, 0), 'interrupted',
            ('rollback', 4), ('recovery_base', 'probe', 0, None)])
        self.assertEqual(run.state['completed'], list(cycle.PHASES))
        run.summarize.assert_called_once_with()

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

    def test_chunked_delivery_records_only_after_terminating_chunk(self):
        handler = lan.DeviceProxy.__new__(lan.DeviceProxy)
        headers = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
        chunks = b'3\r\nabc\r\n2\r\nde\r\n'
        for end in (b'0\r\n\r\n', b''):
            client, server = socket.socketpair()
            with self.subTest(end=end), client, server, http.client.HTTPResponse(client) as response:
                server.sendall(headers + chunks + end)
                server.shutdown(socket.SHUT_WR)
                response.begin()
                handler.wfile = io.BytesIO()
                traffic = p4.DeviceTraffic('corrupt-delivery')
                if not end:
                    with self.assertRaises(http.client.IncompleteRead):
                        handler.stream_response(response, traffic, True)
                    self.assertIsNone(getattr(traffic, 'corruption', None))
                    continue
                handler.stream_response(response, traffic, True)
                self.assertEqual(handler.wfile.getvalue(), b'`bcde')
                self.assertEqual(traffic.corruption, dict(size=5, original=hashlib.sha256(b'abcde').hexdigest(),
                                                          altered=hashlib.sha256(b'`bcde').hexdigest()))

    def test_invalid_or_empty_delivery_has_no_corruption_record(self):
        handler = lan.DeviceProxy.__new__(lan.DeviceProxy)
        for body, length in ((b'abc', '2'), (b'abc', '4'), (b'abc', '+3'), (b'abc', ''),
                             (b'abc', 'invalid'), (b'', None), (b'', '0')):
            with self.subTest(body=body, length=length):
                response = io.BytesIO(body)
                response.status = 200
                response.getheader = Mock(return_value=length)
                handler.wfile = io.BytesIO()
                traffic = p4.DeviceTraffic('corrupt-delivery')
                handler.stream_response(response, traffic, True)
                self.assertIsNone(getattr(traffic, 'corruption', None))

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

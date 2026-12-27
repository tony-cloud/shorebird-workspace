"""Offline synthetic fixtures for the P4 receipt and event matrix."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
import uuid

import p4_matrix as matrix


def digest(text):
    return sha256(text.encode()).hexdigest()


def fixture(root, runtime, database):
    folder = root / runtime / database
    folder.mkdir(parents=True)
    receipt, events = folder / 'receipt.json', folder / 'events.ndjson'
    write_fixture(receipt, events, runtime, database)
    return receipt, events


def write_fixture(receipt, events, runtime, database, *, disposable=False):
    platform, abi, profile, environments = matrix.HOSTS[runtime]
    apple = runtime == 'interpreter'
    target = digest(runtime + database)
    head = ('a' if runtime == 'native-aot' else 'c') * 40
    source = {name: {'head': head} for name in matrix.SOURCES}
    source['shorebird-server']['head'] = 'b' * 40
    db = {'driver': database}
    if database == 'postgres':
        db['version'] = 'postgres (PostgreSQL) 15.14 (private-host)'
    else:
        db['module'] = 'modernc.org/sqlite v1.30.0'
    work = f'/private-host/{runtime}/{database}'
    toolchain = dict(toolchain_id='sha256:' + digest(runtime), catalog_sha256=digest(runtime + 'catalog'),
                     security_profile='hardened', diversification_profile_id=None, min_delegations_version=1,
                     engine_revision=head, upstream_engine_revision=head, flutter_revision=head,
                     dart_sdk_revision=head, cli_revision=head)
    files = ['scripts/p4_lifecycle.py', 'scripts/selection_v3.py', 'scripts/selection_v3_issue.py',
             'testapps/p4_live/lib/main.dart']
    if apple:
        files += ['scripts/p4_apple_lifecycle.py', 'testapps/p4_dalimaster/lib/observation.dart',
                  'testapps/p4_dalimaster/lib/libusb_probe.dart.inc', 'testapps/p4_dalimaster/macos/P4Observation.swift',
                  'scripts/p4_dalimaster_guest.py', 'testapps/p4_dalimaster/macos/p4_guest.zsh']
    else:
        files += ['testapps/p4_live/android/MainActivity.kt']
    inputs = dict(toolchain=toolchain, independent_selection_sha256=digest(runtime + 'selection'),
                  fixture_source_sha256={path: digest(runtime + path) for path in files},
                  server_build=dict(vcs_revision='b' * 40, vcs_modified=False, sqlite_module_version='v1.30.0'))
    data = dict(schema='open-shorebird.p4-lifecycle-receipt', version=1,
                evidence_class='stock-publisher-and-installed-host', stages=[],
                status='passed', cleanup='complete', live_gate='open', workspace_source=source,
                observations=work + '/events.ndjson', runtime=runtime, database=database,
                database_runtime=db, host=dict(platform=platform, abi=abi, environment=environments[-1]),
                target=dict(id=target, platform=platform, arch='aarch64', runtime_profile=profile),
                inputs=inputs)
    rows = [dict(type='fixture-start', runtime=runtime, database=database)]
    request_types = dict(app_id='str', release_version='str', platform='str', arch='str', runtime_profile='str',
                         base_artifact_hash='str', host_abi_hash='str' if apple else 'NoneType', toolchain_id='str',
                         security_profile='str', diversification_profile_id='NoneType', manifest_sha256='str',
                         client_id_hash='str', channel='str', nonce='str', prior='dict')
    numbers = {'base': 0, 'paid-first': 7, 'paid-second': 9}
    generation = 1
    epoch = 1
    signing = ['device_local_keychain' if apple else 'software']
    passed = dict(outcome='passed', code=None, micros=100)
    refused = dict(outcome='refused', code='config_digest_mismatch', micros=None)
    enrolled = False
    wrapped = False

    def emit(kind, **fields):
        rows.append(dict(type=kind, **fields))

    def launch(content, *, selected=None, result=None, fault=None, reason=None, race=False, tampered=False,
               operations=(), offline=False):
        selected = selected or content
        provider = dict(store='AppleDataProtectionKeychain' if apple else 'AndroidKeyStore',
                        signing=signing if enrolled else [], wrapping=signing if wrapped else [],
                        wrapped_entries=int(wrapped))
        state = dict(version=3, generation=str(generation), epoch=str(epoch),
                     grant_sha256=digest(target + selected + str(epoch)),
                     patch_number=str(numbers[selected]) if selected != 'base' else None,
                     next_reason=reason or ('selected_base' if selected == 'base' else 'ready'))
        if reason == 'no_authorization':
            state.update(epoch='0', grant_sha256=None)
        emit('app-observation', phase=name, nonce=digest(str(len(rows)))[:32], process_id=len(rows),
             content=content, running=numbers[content], next=0 if reason == 'content_unavailable' else numbers[selected],
             result=result,
             integrity=refused if tampered else passed, provider=None if tampered else provider,
             selection=state, app_data_sha256=digest(work))
        if not race:
            emit('device-traffic-summary', phase=name, fault=fault,
                 operations=operations, attempts=[label for label, _ in operations])
        if offline and apple:
            emit('offline-apple-launch', process_id=rows[-2]['process_id'],
                 owned_update_and_publisher_services='stopped')

    def update(content, selected, *, fault=None, status=200, cached=False):
        nonlocal wrapped
        operations = [('authority', 200), ('check', 200)]
        if status == 404:
            operations.append(('delivery', 404))
        elif selected != 'base' and not fault:
            if not cached:
                operations.append(('delivery', 200))
            operations += [('challenge', 200), ('redeem', 200)]
            wrapped = True
        missing = disposable and status == 404
        launch(content, selected='base' if fault and not missing else selected,
               reason='content_unavailable' if missing else None, result=-1 if fault else int(selected != 'base'),
               fault=fault, operations=operations)
        outcome = 'base' if selected == 'base' else 'patch'
        emit('signed-device-check', phase=name, generation=str(generation), epoch=str(epoch),
             request_datatypes=request_types, request_protocol=3, target=outcome, outcome=outcome,
             patch_number=None if selected == 'base' else str(numbers[selected]),
             operations=operations, grant_sha256=digest(target + selected + str(epoch)),
             installed_sha256=None if selected == 'base' else digest(selected + '-artifact'),
             statement_sha256=None if selected == 'base' else digest(selected))

    def publisher(variant=None):
        if apple:
            statements = [digest(variant)] if variant else []
            emit('publisher-key-requests', phase=name, http_requests=len(statements),
                 provider_ca_sha256=digest('interpreter_provider_ca_sha256'),
                 completed_key_response_statements=statements,
                 authorized_and_denied_resolutions=[dict(status=200, statement_sha256=h) for h in statements])

    def paid(before, after, *, cached=False):
        update(before, after, cached=cached)
        publisher(after)
        launch(after)

    for name, evidence in matrix.stages(runtime).items():
        data['stages'].append(dict(name=name, status='passed', evidence_class=evidence))
        rows.append(dict(type='stage-start', phase=name))
        if name == 'database-and-https-service':
            rows.append(dict(type='service-start', step='go-service', cwd=work, argv=['private-host']))
            rows.append(dict(type='go-health', database=database, status='ready', storage='Local filesystem'))
        elif name == 'stock-release-and-finalize':
            emit('verified-release-authority', target_id=target, generation='1')
        elif name in ('clean-installed-signed-base', 'paid-assignment-before-enrollment'):
            update('base', 'base')
        elif name == 'stock-patch-finalization-and-mapping':
            for variant in ('paid-first', 'paid-second'):
                if apple:
                    emit('verified-interpreter-artifact', variant=variant, statement_sha256=digest(variant),
                         artifact_sha256=digest(variant + '-artifact'))
                emit('published-patch', variant=variant, patch_number=numbers[variant], patch_id=numbers[variant])
        elif name == 'account-binding-and-provider-proof':
            emit('authorized-enrollment', binding_revision='1', installation_key_id='p256-sha256:' + digest(work))
            enrolled = True
            launch('base', result=True, fault='capture-enrollment', operations=[('challenge', 200), ('redeem', 200)])
            emit('enrollment-proof-replay', status=403, code='challenge_invalid')
        elif name == 'invalid-selection-signer-and-protocol':
            for fault in ('wrong-signer', 'downgrade'):
                update('base', 'paid-first', fault=fault)
                launch('base', offline=True)
                publisher()
            emit('refusal-observation', provider_callbacks='unobserved', key_metadata='unchanged',
                 provisioning_http_attempts=0)
        elif name == 'paid-patch-reconstruction-and-perpetual-offline':
            paid('base', 'paid-first')
            launch('paid-first', offline=True)
            emit('storage-authorization-observation', requests=1, authorization_header_seen=False)
        elif name.startswith('entitlement-change-'):
            launch('paid-first', selected='base', result=-1, race=True)
            publisher('paid-second')
            emit('entitlement-race', barrier='publisher-key-response' if apple else 'before-proof-redemption',
                 redemption_status=403, operations=[('redeem', 403)])
            update('base', 'base')
        elif name == 'higher-variant-then-authorized-lower-patch':
            paid('base', 'paid-second')
            paid('paid-second', 'paid-first')
        elif name == 'stock-rollback-and-rollforward':
            emit('stock-patch-eligibility', action='rollback', patch_id=7)
            update('paid-first', 'base')
            launch('base')
            emit('stock-patch-eligibility', action='rollforward', patch_id=7)
            epoch += 1
            paid('base', 'paid-first', cached=disposable)
        elif name == 'bounded-offline-grant-and-expiry':
            update('paid-first', 'paid-first')
            launch('paid-first', offline=True)
            launch('base', reason='expired', offline=True)
            update('base', 'base')
            epoch += 1
            paid('base', 'paid-first', cached=disposable)
        elif 'revocation' in name:
            generation += 1
            epoch = 1
            emit('verified-release-authority', target_id=target, generation=str(generation))
            emit('online-signer-revocation', generation=str(generation), prior_key_id=digest(str(generation - 1)),
                 active_key_id=digest(str(generation)))
            outage = name.startswith('higher-generation')
            variant = 'paid-second' if disposable and outage else 'paid-first'
            if outage:
                update('paid-first', variant, fault='missing-delivery', status=404)
                if disposable:
                    launch('base', selected=variant, offline=True, reason='content_unavailable')
                    publisher()
                else:
                    launch('base', offline=True)
            else:
                update('paid-first', 'paid-first', fault=name)
                launch('base', reason='no_authorization', offline=True)
                publisher()
                emit('revocation-before-invalid-selection', fault=name, cold_boot='base', generation=str(generation),
                     former_generation=str(generation - 1), provider_callbacks='unobserved',
                     previous_grant_sha256=digest(target + 'paid-first'))
            update('base', variant)
            if disposable and outage:
                publisher(variant)
            launch(variant, offline=True)
        elif name.startswith('tampered-signed-'):
            if apple:
                emit('macos-interpreter-startup-refusal', integrity=refused, dart_observation=False,
                     nonce=digest('refusal')[:32], process_id=len(rows))
            else:
                launch('base', tampered=True, result=-1)
            launch('paid-second' if disposable else 'paid-first', offline=True)
        rows.append(dict(type='stage-finish', phase=name, status='passed'))
    rows.append(dict(type='storage-authorization-observation', requests=2, authorization_header_seen=False))
    receipt.write_text(json.dumps(data))
    events.write_text(''.join(json.dumps(row) + '\n' for row in rows))


def disposable_fixture(receipt, events):
    write_fixture(receipt, events, 'interpreter', json.loads(receipt.read_text())['database'], disposable=True)
    data = json.loads(receipt.read_text())
    host, inputs = data['host'], data['inputs']
    data['app_id'] = str(uuid.UUID(digest(data['database'])[:32]))
    host.update(environment='guarded foreground login', storage_mode='isolated-user-v1',
                bundle_id=matrix.GUARDED_BUNDLE, app_group='A123456789.' + matrix.GUARDED_BUNDLE,
                uid=501, team='43FN6K7B4C')
    for key in ('server_sha256', 'root_sha256', 'release_trust_sha256', 'tls_fixture_manifest_sha256',
                'interpreter_provider_ca_sha256', 'update_ca_sha256'):
        inputs[key] = digest(key)
    inputs['producer_scope'] = dict(scope='darwin-arm64-macos-arm64-interpreter-full',
                                    host='darwin-arm64', target='macos-arm64', provenance='locally-controlled-build',
                                    sha256=digest('scope_sha256'), producer_record_sha256=digest('producer'))
    inputs['fixture_source_sha256'] = {file: digest(file) for file in (
        'scripts/p4_lifecycle.py', 'scripts/p4_guarded_apple.py', 'scripts/p4_signed_macos.py')}
    inputs['fixture_source_sha256']['testapps/p4_live/macos/pubspec.lock'] = digest('lock')
    authority = data['apple_cache_authority'] = dict(layout='shorebird-apple-signed-macos-v1', build_uid=501)
    for key in ('cli_sha256', 'cli_requirement_sha256', 'protected_inventory_sha256', 'deployment_sha256',
                'scope_sha256', 'sdk_members_sha256', 'overlay_sha256'):
        authority[key] = digest(key)
    engine = digest('engine')
    data['build_dependencies'] = dict(host='darwin-arm64', resolution='offline verify-only',
                                      catalog_sha256=inputs['toolchain']['catalog_sha256'],
                                      tools={'macos-full-engine': dict(code_sha256=engine)})
    data['apple_disposable'] = dict(
        distribution='Developer ID Application', native_inputs_sha256=digest(data['app_id']),
        pubspec_lock_sha256=digest('lock'), certificate_sha256=digest('certificate'),
        provisioning_profile_sha256=digest('profile'), engine_code_sha256=engine,
        distribution_measurements=dict(engine_code_sha256=engine, executable_sha256=digest('executable'),
                                       packaged_yaml_sha256=digest('policy'), hardened_runtime=True))
    for row in data['stages']:
        row['evidence_class'] = row['evidence_class'].replace('macos-dalimaster', 'macos-disposable')

    def launch(action, nonce, pid):
        return dict(type='guarded-apple-launch', action=action, nonce=nonce, process_id=pid,
                    storage_mode=host['storage_mode'], engine_code_sha256=engine,
                    sandbox_policy='signed-app-sandbox-v1', uid=host['uid'], bundle_id=host['bundle_id'],
                    container_verified=True, outside_read_denied=True, outside_write_denied=True)

    rows = []
    marker = None
    for line in events.read_text().splitlines():
        row = json.loads(line)
        if row['type'] == 'stage-finish':
            for step in matrix.SIGNED_STEPS.get(row['phase'], ()):
                rows.append(dict(type='protected-apple-inventory-verified', step=step, **authority))
        if row['type'] in ('app-observation', 'macos-interpreter-startup-refusal'):
            action = 'refused-update'
            if row['type'] == 'app-observation':
                marker = marker or digest(row['nonce'])
                row['app_data_sha256'] = marker
                row['integrity']['source'] = 'shorebird_integrity_status'
                row['provider']['group'] = host['app_group']
                if row['result'] is None:
                    action = 'probe'
                    row['rendered_content'] = row['content']
                else:
                    action = 'enroll' if row['result'] is True else 'update'
            rows.append(launch(action, row['nonce'], row['process_id']))
        rows.append(row)
    cleanup = digest('cleanup')[:32]
    rows.append(launch('cleanup', cleanup, len(rows)))
    rows.append(dict(type='owned-guarded-apple-state-removed', uid=501, bundle_id=host['bundle_id'],
                     app_group=host['app_group'], storage_mode=host['storage_mode'], app_id=data['app_id'],
                     run_id_sha256=digest('run-' + data['database']), keychain_verified=True,
                     container_preserved=True, cleanup_nonce=cleanup))
    receipt.write_text(json.dumps(data))
    events.write_text(''.join(json.dumps(row) + '\n' for row in rows))


class MatrixTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.pairs = [fixture(Path(root.name), runtime, database)
                      for runtime in matrix.HOSTS for database in matrix.DATABASES]
        self.receipt, self.events = self.pairs[0]

    def run_cli(self, pairs, expected, *, macos_only=False):
        args = [arg for r, e in pairs for arg in ('--pair', str(r), str(e))]
        if macos_only:
            args.append('--macos-only')
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(matrix.main(args), expected)
        self.assertNotIn('private-host', out.getvalue() + err.getvalue())
        if expected:
            self.assertFalse(out.getvalue())
            self.assertTrue(err.getvalue())
        return out.getvalue()

    def test_macos_only_never_opens_the_four_cell_gate(self):
        pairs = self.pairs[2:]
        for invalid in (self.pairs, self.pairs[:2], self.pairs[1:3], pairs[:1], pairs[:1] * 2):
            self.run_cli(invalid, 1, macos_only=True)
        self.run_cli(pairs, 1)
        report = json.loads(self.run_cli(pairs, 0, macos_only=True))
        self.assertEqual((report['macos_gate'], report['live_gate']), ('open', 'closed'))
        self.assertEqual({cell['database'] for cell in report['cells']}, set(matrix.DATABASES))
        for pair in pairs:
            disposable_fixture(*pair)
        self.run_cli(pairs, 0, macos_only=True)
        self.run_cli(self.pairs, 0)
        self.run_cli(pairs, 1)

    def test_macos_pairs_must_have_distinct_targets_and_matching_inputs(self):
        pairs = self.pairs[2:]
        disposable_fixture(*pairs[0])
        self.run_cli(pairs, 1, macos_only=True)
        disposable_fixture(*pairs[1])
        receipt, events = pairs[1]
        original = receipt.read_text()
        for field in ('certificate_sha256', 'provisioning_profile_sha256', 'pubspec_lock_sha256',
                      'engine_code_sha256'):
            data = json.loads(original)
            data['apple_disposable'][field] = digest('different')
            receipt.write_text(json.dumps(data))
            self.run_cli(pairs, 1, macos_only=True)
        data = json.loads(original)
        data['inputs']['server_sha256'] = digest('other-server')
        receipt.write_text(json.dumps(data))
        self.run_cli(pairs, 1, macos_only=True)
        target = json.loads(original)['target']['id']
        other = json.loads(pairs[0][0].read_text())['target']['id']
        receipt.write_text(original.replace(target, other))
        events.write_text(events.read_text().replace(target, other))
        self.run_cli(pairs, 1, macos_only=True)

    def test_disposable_evidence_must_bind_signed_launchers_processes_and_cleanup(self):
        for pair in self.pairs[2:]:
            disposable_fixture(*pair)
        self.run_cli(self.pairs, 0)
        for kind, changes in (
            ('protected-apple-inventory-verified', dict(cli_sha256=digest('other'))),
            ('protected-apple-inventory-verified', dict(type='missing')),
            ('guarded-apple-launch', dict(nonce=digest('other')[:32])),
            ('offline-apple-launch', dict(owned_update_and_publisher_services='running')),
            ('offline-apple-launch', dict(type='missing')),
            ('publisher-key-requests', dict(type='missing')),
            ('publisher-key-requests', dict(http_requests=1)),
            ('verified-interpreter-artifact', dict(statement_sha256=digest('other'))),
            ('app-observation', dict(app_data_sha256=digest('other'))),
            ('app-observation', dict(provider=dict(group='foreign', store='AppleDataProtectionKeychain'))),
            ('guarded-apple-launch', dict(engine_code_sha256=digest('other'))),
            ('owned-guarded-apple-state-removed', dict(type='missing')),
            ('owned-guarded-apple-state-removed', dict(keychain_verified=False)),
            ('owned-guarded-apple-state-removed', dict(container_preserved=False)),
            ('owned-guarded-apple-state-removed', dict(cleanup_nonce=digest('other')[:32])),
        ):
            with self.subTest(kind=kind, changes=changes):
                self.reject_event(kind, changes, pair=2)

    def test_disposable_launch_and_observation_must_share_a_stage(self):
        for pair in self.pairs[2:]:
            disposable_fixture(*pair)
        path = self.pairs[2][1]
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        launch = next(i for i, row in enumerate(rows) if row['type'] == 'guarded-apple-launch')
        previous_finish = max(i for i, row in enumerate(rows[:launch]) if row['type'] == 'stage-finish')
        rows.insert(previous_finish, rows.pop(launch))
        path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
        self.run_cli(self.pairs, 1)

    def test_disposable_app_observations_require_integrity_status(self):
        for pair in self.pairs[2:]:
            disposable_fixture(*pair)
        for integrity in (
            dict(outcome='passed'),
            dict(outcome='passed', source='launch-output'),
            dict(outcome='unknown', source='shorebird_integrity_status'),
            dict(outcome='refused', source='shorebird_integrity_status'),
        ):
            with self.subTest(integrity=integrity):
                self.reject_event('app-observation', dict(integrity=integrity), pair=2)
        self.reject_event('app-observation', dict(integrity=dict(outcome='passed')), index=-1, pair=2)

    def test_disposable_requires_signed_sandbox_on_every_launch(self):
        for pair in self.pairs[2:]:
            disposable_fixture(*pair)
        kind = 'guarded-apple-launch'
        rows = [json.loads(line) for line in self.pairs[2][1].read_text().splitlines()]
        launches = [row for row in rows if row['type'] == kind]
        self.assertEqual({row['action'] for row in launches}, {'update', 'probe', 'enroll', 'refused-update', 'cleanup'})
        for index, row in enumerate(launches):
            with self.subTest(action=row['action'], index=index):
                self.reject_event(kind, dict(outside_read_denied=False), index=index, pair=2)
        for changes in (
            dict(sandbox_policy='unknown'), dict(sandbox_profile_sha256=digest('sandbox')),
            dict(uid=502), dict(uid=501.0), dict(bundle_id='foreign'),
            dict(container_verified=False), dict(container_verified=1), dict(outside_read_denied=1),
            dict(outside_write_denied=False), dict(outside_write_denied=1),
        ):
            with self.subTest(changes=changes):
                self.reject_event(kind, changes, pair=2)
        for row in launches:
            for field in ('sandbox_policy', 'uid', 'bundle_id', 'container_verified',
                          'outside_read_denied', 'outside_write_denied'):
                del row[field]
            row['sandbox_profile_sha256'] = digest('sandbox')
        self.pairs[2][1].write_text(''.join(json.dumps(row) + '\n' for row in rows))
        self.run_cli(self.pairs, 1)

    def test_disposable_paid_keys_and_unchanged_refusal_metadata(self):
        for pair in self.pairs[2:]:
            disposable_fixture(*pair)
        provider = dict(store='AppleDataProtectionKeychain', group='A123456789.' + matrix.GUARDED_BUNDLE,
                        signing=['device_local_keychain'], wrapping=[], wrapped_entries=0)
        self.reject_event('app-observation', dict(provider=provider),
                          phase='paid-patch-reconstruction-and-perpetual-offline', pair=2)
        self.reject_event('signed-device-check', dict(statement_sha256=digest('paid-second')),
                          phase='paid-patch-reconstruction-and-perpetual-offline', pair=2)
        provider.update(wrapping=['device_local_keychain'], wrapped_entries=1)
        self.reject_event('app-observation', dict(provider=provider),
                          phase='invalid-selection-signer-and-protocol', pair=2)
        provider.update(signing=[])
        self.reject_event('app-observation', dict(provider=provider),
                          phase='paid-assignment-before-enrollment', pair=2)

    def test_disposable_regrants_require_fresh_proof_and_exact_cold_activation(self):
        for pair in self.pairs[2:]:
            disposable_fixture(*pair)
        self.run_cli(self.pairs, 0)
        for phase in ('stock-rollback-and-rollforward', 'bounded-offline-grant-and-expiry'):
            for kind, index, change in (
                ('signed-device-check', -1, dict(installed_sha256=digest('other'))),
                ('signed-device-check', -1, dict(statement_sha256=digest('paid-second'))),
                ('app-observation', -2, dict(result=0)),
                ('app-observation', -1, dict(rendered_content='base')),
                ('device-traffic-summary', -2, dict(attempts=['authority', 'check', 'delivery', 'challenge', 'redeem'])),
                ('publisher-key-requests', -1, dict(completed_key_response_statements=[digest('paid-second')])),
            ):
                with self.subTest(phase=phase, kind=kind, change=change):
                    self.reject_event(kind, change, phase=phase, index=index, pair=2)
        path = self.pairs[2][1]
        raw = path.read_text()
        for key in ('epoch', 'grant_sha256'):
            rows = [json.loads(line) for line in raw.splitlines()]
            lower = [row for row in rows if row['type'] == 'signed-device-check'
                     and row['phase'] == 'higher-variant-then-authorized-lower-patch'][-1]
            regrant = [row for row in rows if row.get('phase') == 'stock-rollback-and-rollforward']
            [row for row in regrant if row['type'] == 'signed-device-check'][-1][key] = lower[key]
            for app in [row for row in regrant if row['type'] == 'app-observation'][-2:]:
                app['selection'][key] = lower[key]
            path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
            self.run_cli(self.pairs, 1)

    def test_disposable_delivery_is_required_for_fresh_content_and_outage_recovery(self):
        for pair in self.pairs[2:]:
            disposable_fixture(*pair)
        path = self.pairs[2][1]
        raw = path.read_text()
        outage = 'higher-generation-revocation-while-delivery-unavailable'
        rollforward = 'stock-rollback-and-rollforward'
        for phase, index, change, expected in (
            ('paid-patch-reconstruction-and-perpetual-offline', 0, 'remove-delivery', 1),
            ('higher-variant-then-authorized-lower-patch', 1, 'remove-delivery', 1),
            (outage, 0, 'remove-delivery', 1),
            (outage, 1, 'remove-delivery', 1),
            (rollforward, 1, 'remove-challenge', 1),
            (rollforward, 1, 'remove-redeem', 1),
            (rollforward, 1, 'failed-delivery', 1),
            (rollforward, 1, 'fresh-delivery', 0),
        ):
            with self.subTest(phase=phase, change=change, index=index):
                rows = [json.loads(line) for line in raw.splitlines()]
                selected = [i for i, row in enumerate(rows) if row['type'] == 'signed-device-check'
                            and row['phase'] == phase][index]
                check, traffic = rows[selected], rows[selected - 1]
                self.assertEqual(traffic['type'], 'device-traffic-summary')
                if change.startswith('remove-'):
                    operations = [op for op in check['operations'] if op[0] != change.removeprefix('remove-')]
                else:
                    operations = check['operations']
                    operations.insert(2, ['delivery', 200 if change == 'fresh-delivery' else 404])
                check['operations'] = traffic['operations'] = operations
                traffic['attempts'] = [op[0] for op in operations]
                path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
                self.run_cli(self.pairs, expected)
        path.write_text(raw)
        self.reject_event('app-observation', dict(content='paid-second', running=9), phase=outage, pair=2)
        self.reject_event('app-observation', dict(content='paid-first', running=7), phase=outage, index=-1, pair=2)
        self.reject_event('publisher-key-requests', dict(http_requests=0), phase=outage, index=-1, pair=2)

    def test_disposable_launch_actions_and_run_identity(self):
        pairs = self.pairs[2:]
        for pair in pairs:
            disposable_fixture(*pair)
        # The third launch enrolls the app and the fifth probes the unmodified base offline.
        for index in (2, 4):
            self.reject_event('guarded-apple-launch', dict(action='update'), index=index, pair=2)
        self.reject_event('owned-guarded-apple-state-removed', dict(run_id_sha256=digest('run-postgres')), pair=2)
        receipt, events = pairs[0]
        raw, log = receipt.read_text(), events.read_text()
        for other in ('not-a-uuid', json.loads(pairs[1][0].read_text())['app_id']):
            app_id = json.loads(raw)['app_id']
            receipt.write_text(raw.replace(app_id, other))
            events.write_text(log.replace(app_id, other))
            self.run_cli(pairs, 1, macos_only=True)

    def test_transferred_matrix(self):
        result = self.run_cli(self.pairs, 0)
        self.assertEqual(result, self.run_cli(reversed(self.pairs), 0))
        data = json.loads(result)
        self.assertEqual(data['live_gate'], 'open')
        self.assertEqual(data['provider_callbacks'], 'unobserved')
        self.assertEqual(len(data['cells']), 4)
        for receipt, events in self.pairs:
            cell = next(c for c in data['cells'] if c['receipt_sha256'] == sha256(receipt.read_bytes()).hexdigest())
            self.assertEqual(cell['events_sha256'], sha256(events.read_bytes()).hexdigest())

    def test_missing_duplicate_and_swapped(self):
        self.run_cli(self.pairs[:-1], 1)
        self.run_cli(self.pairs[1:] + [self.pairs[1]], 1)
        self.run_cli([(self.receipt, self.pairs[1][1])] + self.pairs[1:], 1)
        self.events.unlink()
        self.run_cli(self.pairs, 1)

    def test_invalid_receipt(self):
        original = self.receipt.read_text()
        for key, value in [('status', 'failed'), ('cleanup', 'failed'), ('version', True),
                           ('evidence_class', 'input-validation'), ('stages', []),
                           ('observations', '/other/events.ndjson'), ('failed_stage', 'other'),
                           ('host.abi', 'x86'), ('database_runtime.driver', 'postgres'),
                           ('target.id', '1' * 64), ('workspace_source.flutter.head', 'f' * 40),
                           ('inputs.toolchain.toolchain_id', 'sha256:' + 'c' * 64),
                           ('inputs.toolchain.cli_revision', 'f' * 40),
                           ('inputs.independent_selection_sha256', 'b' * 64),
                           ('inputs.server_build.vcs_revision', 'f' * 40),
                           ('inputs.server_build.vcs_modified', True), ('inputs.server_build.vcs_modified', 0),
                           ('inputs.server_build.sqlite_module_version', 'v1.31.0'),
                           ('database_runtime.module', 'modernc.org/sqlite v1.32.0'),
                           ('inputs.fixture_source_sha256', {'scripts/p4_lifecycle.py': 'b' * 64})]:
            with self.subTest(key=key):
                data = json.loads(original)
                node = data
                *path, field = key.split('.')
                for part in path:
                    node = node[part]
                node[field] = value
                self.receipt.write_text(json.dumps(data))
                self.run_cli(self.pairs, 1)

    def test_other_fixture_digests_must_match(self):
        data = json.loads(self.receipt.read_text())
        data['inputs']['fixture_source_sha256']['scripts/selection_v3.py'] = 'f' * 64
        self.receipt.write_text(json.dumps(data))
        self.run_cli(self.pairs, 1)

    def test_sqlite_version_absent_from_build(self):
        data = json.loads(self.receipt.read_text())
        del data['database_runtime']['module']
        self.receipt.write_text(json.dumps(data))
        self.run_cli(self.pairs, 1)
        del data['inputs']['server_build']['sqlite_module_version']
        self.receipt.write_text(json.dumps(data))
        result = json.loads(self.run_cli(self.pairs, 0))
        cell = next(c for c in result['cells'] if c['runtime'] == 'native-aot' and c['database'] == 'sqlite')
        self.assertNotIn('sqlite_module_version', cell)

    def test_server_must_match_across_platforms(self):
        for receipt, _ in self.pairs[:2]:
            data = json.loads(receipt.read_text())
            data['workspace_source']['shorebird-server']['head'] = 'f' * 40
            data['inputs']['server_build']['vcs_revision'] = 'f' * 40
            receipt.write_text(json.dumps(data))
        self.run_cli(self.pairs, 1)

    def reject_event(self, kind, changes, *, phase=None, index=0, pair=0):
        path = self.pairs[pair][1]
        original = path.read_text()
        rows = [json.loads(line) for line in original.splitlines()]
        match = [row for row in rows if row['type'] == kind and (phase is None or row.get('phase') == phase)][index]
        match.update(changes)
        path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
        try:
            self.run_cli(self.pairs, 1)
        finally:
            path.write_text(original)

    def test_launch_and_selection_evidence(self):
        paid = 'paid-patch-reconstruction-and-perpetual-offline'
        for changes in [dict(app_data_sha256='0' * 64), dict(content='base', running=0), dict(running=9)]:
            with self.subTest(changes=changes):
                self.reject_event('app-observation', changes, phase=paid, index=-1)
        for changes in [dict(request_protocol=2), dict(request_protocol=3.0), dict(request_datatypes={}),
                        dict(patch_number=7), dict(patch_number='9'), dict(outcome='base'), dict(operations=[])]:
            with self.subTest(changes=changes):
                self.reject_event('signed-device-check', changes, phase=paid)
        self.reject_event('device-traffic-summary', dict(attempts=['check']), phase=paid, index=-1)
        self.reject_event('published-patch', dict(patch_number=True))
        self.reject_event('published-patch', dict(patch_number=7), index=1)
        self.reject_event('app-observation', dict(running=False))
        self.reject_event('app-observation', dict(selection={'next_reason': 'ready'}),
                          phase='bounded-offline-grant-and-expiry', index=2)

    def test_clean_base_needs_admission_but_pre_enrollment_can_lack_log_match(self):
        unknown = dict(outcome='unknown', code=None, micros=None)
        self.reject_event('app-observation', dict(integrity=unknown), phase='clean-installed-signed-base')
        rows = [json.loads(line) for line in self.events.read_text().splitlines()]
        app = next(row for row in rows if row['type'] == 'app-observation'
                   and row['phase'] == 'paid-assignment-before-enrollment')
        app['integrity'] = unknown
        self.events.write_text(''.join(json.dumps(row) + '\n' for row in rows))
        self.run_cli(self.pairs, 0)

    def test_refusal_must_not_reach_provisioning(self):
        phase = 'invalid-selection-signer-and-protocol'
        for index in (0, 1):
            for operation in ('challenge', 'redeem', 'delivery'):
                with self.subTest(index=index, operation=operation):
                    changes = dict(operations=[['check', 200], [operation, 200]])
                    self.reject_event('signed-device-check', changes, phase=phase, index=index)
                    self.reject_event('device-traffic-summary', changes, phase=phase, index=2 * index)
                    self.reject_event('device-traffic-summary', dict(attempts=['check', operation]),
                                      phase=phase, index=2 * index)

    def test_paid_grant_matches_installed_state(self):
        phase = 'paid-patch-reconstruction-and-perpetual-offline'
        rows = [json.loads(line) for line in self.events.read_text().splitlines()]
        selection = next(row['selection'] for row in rows if row['type'] == 'app-observation'
                         and row['phase'] == phase)
        for changes in [dict(grant_sha256='f' * 64), dict(epoch='2'), dict(generation='2'), dict(patch_number='9')]:
            with self.subTest(changes=changes):
                self.reject_event('signed-device-check', changes, phase=phase)
                for index in (0, 1, 2):
                    self.reject_event('app-observation', dict(selection={**selection, **changes}),
                                      phase=phase, index=index)

    def test_enrollment_and_revocation_evidence(self):
        self.reject_event('authorized-enrollment', dict(type='missing'))
        self.reject_event('app-observation', dict(result=1), phase='account-binding-and-provider-proof')
        self.reject_event('enrollment-proof-replay', dict(status=200))
        self.reject_event('online-signer-revocation', dict(generation='1'))
        self.reject_event('revocation-before-invalid-selection', dict(fault='revocation-with-forged-selection'))
        self.reject_event('revocation-before-invalid-selection', dict(provider_callbacks='observed'))
        self.reject_event('signed-device-check', dict(operations=[['delivery', 200]]),
                          phase='higher-generation-revocation-while-delivery-unavailable')

    def test_tamper_and_restore(self):
        self.reject_event('app-observation', dict(integrity={'outcome': 'passed'}), index=-2)
        self.reject_event('macos-interpreter-startup-refusal', dict(dart_observation=True), pair=2)
        self.reject_event('macos-interpreter-startup-refusal', dict(type='app-observation'), pair=2)
        for pair in (0, 2):
            with self.subTest(pair=pair):
                self.reject_event('app-observation', dict(integrity={'outcome': 'refused'}), index=-1, pair=pair)
                self.reject_event('app-observation', dict(provider={'signing': []}), index=-1, pair=pair)

    def test_must_observe_storage_after_last_stage(self):
        for count in (0, -1, True, 1.5):
            with self.subTest(count=count):
                self.reject_event('storage-authorization-observation', dict(requests=count), index=-1)
        rows = self.events.read_text().splitlines()
        rows.insert(1, rows.pop())
        self.events.write_text('\n'.join(rows))
        self.run_cli(self.pairs, 1)

    def test_incomplete_or_contradictory_log(self):
        original = self.events.read_text()
        for bad in [original.splitlines()[0], original + 'invalid', original * 2,
                    original.replace('"passed"', '"failed"', 1),
                    original.replace('app-observation', 'other', 1),
                    original.replace('unobserved', 'observed'),
                    original.replace('"type":', '"type":"other","type":', 1),
                    original.replace('"sqlite"', '"postgres"', 2).replace('"postgres"', '"sqlite"', 1),
                    original.replace('stage-finish', 'stage-start', 1),
                    original.replace('"target_id": "', '"target_id": "stale')]:
            with self.subTest():
                self.events.write_text(bad)
                self.run_cli(self.pairs, 1)


if __name__ == '__main__':
    unittest.main()

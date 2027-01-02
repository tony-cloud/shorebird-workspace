#!/usr/bin/env python3
"""Offline checks of the generated installer, without Docker or host setup."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / 'scripts/build_public_test_server.py'
HOST = 'updates.example.org'
LOCAL = 'updates.test'


def build(output):
    return subprocess.run(
        [sys.executable, str(BUILDER), '--output', str(output)],
        capture_output=True, text=True, check=True,
        env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='file'),
    )


def fake_tls(tls, host):
    for name in ('ca.crt', 'server.crt', 'server.key'):
        path = tls / name
        path.write_text(f'fixture {name} for {host}')
        path.chmod(0o600)


class PublicTestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name).resolve()
        cls.output = cls.root / 'deploy-shorebird-test.py'
        build(cls.output)
        spec = importlib.util.spec_from_file_location('installer', cls.output)
        cls.app = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.app)

    def setUp(self):
        self.state = self.root / self._testMethodName
        self.state.mkdir(mode=0o700)

    def test_reproducible_build_uses_pinned_server_sources_only(self):
        second = self.state / 'copy.py'
        build(second)
        self.assertEqual(self.output.read_bytes(), second.read_bytes())
        second.write_text('existing')
        with self.assertRaises(subprocess.CalledProcessError):
            build(second)
        self.assertEqual(second.read_text(), 'existing')

        def git(directory, *args):
            return subprocess.check_output(
                ['git', '-C', str(directory), *args], text=True,
                env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='file'),
            ).strip()

        commit = git(ROOT, 'rev-parse', 'HEAD:shorebird-server')
        self.assertEqual(self.app.SOURCE_COMMIT, commit)
        files = git(ROOT / 'shorebird-server', 'ls-tree', '-r', '--name-only', commit,
                    '--', 'Dockerfile', 'go.mod', 'go.sum', 'VERSION', 'LICENSE-MIT',
                    'LICENSE-APACHE', 'cmd/server', 'internal', 'web')
        source = self.state / 'source'
        source.mkdir()
        self.app.extract_source(source)
        self.assertEqual(
            {str(p.relative_to(source)) for p in source.rglob('*') if p.is_file()},
            set(files.splitlines()),
        )
        self.assertEqual((source / 'cmd/server/main.go').read_text().strip(),
                         git(ROOT / 'shorebird-server', 'show', f'{commit}:cmd/server/main.go'))

    def test_tampered_payload_is_rejected_before_extraction(self):
        with patch.object(self.app, 'SOURCE_SHA256', '0' * 64):
            with self.assertRaises(self.app.DeployError):
                self.app.extract_source(self.state)
        self.assertFalse(list(self.state.iterdir()))

    def test_unsafe_archive_entries_are_rejected_even_with_valid_digest(self):
        for name, kind in (('internal/../../escaped', tarfile.REGTYPE),
                           (str(self.root / 'escaped'), tarfile.REGTYPE),
                           ('internal/link', tarfile.SYMTYPE)):
            payload = io.BytesIO()
            with tarfile.open(fileobj=payload, mode='w:gz') as archive:
                member = tarfile.TarInfo(name)
                member.type = kind
                if kind == tarfile.SYMTYPE:
                    member.linkname = '../../escaped'
                archive.addfile(member)
            raw = payload.getvalue()
            with self.subTest(name=name), patch.multiple(
                self.app, SOURCE_B64=base64.b64encode(raw).decode(),
                SOURCE_SHA256=hashlib.sha256(raw).hexdigest(),
            ):
                with self.assertRaises(self.app.DeployError):
                    self.app.extract_source(self.state)
                self.assertFalse((self.root / 'escaped').exists())
                self.assertFalse(list(self.state.iterdir()))

    def test_host_validation(self):
        self.app.validate_host(HOST)
        self.app.validate_host(LOCAL, True)
        for host in ('', 'localhost', '127.0.0.1', '::1', 'https://' + HOST, HOST + ':443',
                     HOST + '/admin', HOST + '\nother.org', '*.example.org', 'a..org',
                     '-a.example.org', 'a' * 64 + '.org', LOCAL):
            with self.subTest(host=host), self.assertRaises(self.app.DeployError):
                self.app.validate_host(host)
        with self.assertRaises(self.app.DeployError):
            self.app.validate_host(HOST, True)

    def test_proxy_exposure(self):
        for host, local, options, ports in (
            (HOST, False, {}, ['127.0.0.1:18081:8080']),
            (HOST, False, {'mode': 'standalone'}, ['80:8080', '443:8443']),
            (LOCAL, True, {'mode': 'standalone'}, ['127.0.0.1:18443:8443']),
        ):
            with self.subTest(host=host, options=options):
                services = self.app.compose_config(host, local, 'fixture', **options)['services']
                self.assertNotIn('ports', services['server'])
                self.assertEqual(services['server']['environment']['SERVER_BASE_URL'], 'https://' + host)
                self.assertCountEqual(services['caddy']['ports'], ports + ['127.0.0.1:18080:18080'])
                rules = self.app.caddyfile(host, local, **options)
                public, dashboard = rules.split('http://:18080')
                self.assertIn('host localhost 127.0.0.1', dashboard)
                self.assertIn('path /auth/register* /auth/verify-email*', dashboard)
                self.assertLess(dashboard.index('respond @registration 404'), dashboard.index('handle @local'))
                self.assertIn('reverse_proxy https://server:8443', public)
                self.assertIn('tls_trust_pool file /etc/caddy/upstream.crt', public)
                self.assertIn('tls_server_name ' + host, public)
                self.assertNotIn('tls_insecure_skip_verify', public)
                self.assertIn('@wrongHost not host ' + host, public)
                self.assertIn('respond @wrongHost 404', public)
                self.assertIn('https://' + host + ':8443' if options else 'auto_https off', public)
                self.assertIn('method POST', public)
                self.assertIn('path ' + ' '.join('/api/v1/patches/' + route for route in (
                    'check', 'events', 'update-authority', 'key-challenges', 'key-redemptions',
                )), public)
                self.assertIn('respond 404', public.split('handle @build')[-1])

    def test_haproxy_snippet_matches_selected_backend(self):
        self.initialize(backend_port=19100)
        snippet = (self.state / 'haproxy.cfg').read_text()
        self.assertIn('hdr(host) -i ' + HOST, snippet)
        self.assertIn('if { ssl_fc }', snippet)
        self.assertIn('set-header X-Forwarded-Proto https', snippet)
        self.assertIn('127.0.0.1:19100', snippet)
        self.assertNotIn('18080', snippet)
        self.assertNotIn('bind ', snippet)
        compose = json.loads((self.state / 'compose.json').read_text())
        self.assertIn('127.0.0.1:19100:8080', compose['services']['caddy']['ports'])
        with self.assertRaises(self.app.DeployError):
            self.initialize()
        with self.assertRaises(self.app.DeployError):
            self.initialize(mode='standalone')

    def initialize(self, host=HOST, **options):
        with patch.object(self.app, 'generate_tls', side_effect=fake_tls):
            return self.app.initialize(self.state, host, False, **options)

    def test_invalid_backend_ports_fail_before_provisioning(self):
        for port, extra in [('443', []), ('18080', []), ('65536', []), ('19100', ['--mode', 'standalone'])]:
            argv = ['installer', HOST, '--backend-port', port, *extra]
            with self.subTest(argv=argv), patch.object(sys, 'argv', argv), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                self.app.main()
            self.assertEqual(error.exception.code, 2)

    def test_stdin_cli_and_fresh_default_deployment(self):
        cli = subprocess.run([sys.executable, '-', '--help'], input=self.output.read_bytes(),
                             capture_output=True, check=True)
        self.assertIn(b'--backend-port', cli.stdout)
        with patch.dict(os.environ, HOME=str(self.state)), patch.object(sys, 'argv', ['-', HOST]), \
                patch.object(sys, 'platform', 'linux'), patch.object(os, 'umask'), \
                patch.object(self.app, 'docker', side_effect=['28.0.0', 'v2.30.0']), \
                patch.object(self.app, 'deploy') as deploy, contextlib.redirect_stdout(io.StringIO()):
            self.app.main()
        state, args = deploy.call_args.args
        self.assertEqual(state, self.state / '.local/share/shorebird-test')
        self.assertEqual(state.stat().st_mode & 0o777, 0o700)
        self.assertEqual((args.host, args.action, args.mode, args.backend_port, args.local_test),
                         (HOST, 'deploy', 'haproxy', 18081, False))

    def test_occupied_backend_and_foreign_projects_are_refused(self):
        with patch.object(self.app.socket, 'socket') as factory:
            bind = factory.return_value.__enter__.return_value.bind
            bind.side_effect = [None, OSError('occupied')]
            with self.assertRaisesRegex(self.app.DeployError, '18081'):
                self.app.check_ports(False)
            bind.assert_called_with(('127.0.0.1', 18081))
        for responses in (['container', '{}'], ['', 'network', '{}'], ['', '', 'image', '{}']):
            with self.subTest(responses=responses), patch.object(self.app, 'docker', side_effect=responses):
                with self.assertRaises(self.app.DeployError):
                    self.app.check_project(self.state, 'fixture')

    def test_private_state_reused_without_printing_secrets(self):
        output = io.StringIO()
        args = SimpleNamespace(host=HOST, mode='haproxy', backend_port=18081, local_test=False, action='deploy')
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output), \
                patch.object(self.app, 'docker', return_value=''), patch.object(self.app, 'check_ports'), \
                patch.object(self.app, 'wait_ready'), patch.dict(os.environ):
            project = self.initialize()
            paths = [self.state / name for name in (
                'bootstrap.json', 'server.env', 'selection-v3.json', 'tls/server.key',
            )]
            original = {path: path.read_bytes() for path in paths}
            self.app.deploy(self.state, args)
            self.assertIn('bootstrap.json', output.getvalue())
            self.assertEqual(self.initialize(), project)
        for path, data in original.items():
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            self.assertEqual(path.read_bytes(), data)
        env = dict(line.split('=', 1) for line in paths[1].read_text().splitlines() if '=' in line)
        self.assertEqual(json.loads(paths[0].read_text())['password'], env['DEFAULT_ADMIN_PASSWORD'])
        for key in ('DEFAULT_ADMIN_PASSWORD', 'JWT_SECRET', 'PATCH_SIGNING_MASTER_KEY'):
            self.assertTrue(env[key])
            self.assertNotIn(env[key], output.getvalue())

    def test_selection_edit_refreshes_server_label_on_redeploy(self):
        project = self.initialize()
        selection = self.state / 'selection-v3.json'
        compose = self.state / 'compose.json'
        config = json.loads(compose.read_text())
        self.assertEqual(config['services']['server']['build']['context'],
                         '${SHOREBIRD_TEST_BUILD_CONTEXT:-./source}')
        stale = self.state / 'source-abandoned'
        stale.mkdir()
        contexts = []
        labels = config['services']['server']['labels']
        key = 'io.shorebird.test.selection'
        self.assertEqual(labels[key], '${SHOREBIRD_TEST_CONFIG_SHA:-}')
        self.assertNotIn(key, config['services']['caddy']['labels'])
        args = SimpleNamespace(host=HOST, mode='haproxy', backend_port=18081, local_test=False, action='deploy')
        observed = []

        def docker(*command, **kwargs):
            if 'build' in command:
                context = Path(os.environ['SHOREBIRD_TEST_BUILD_CONTEXT'])
                self.assertEqual(context.parent, self.state)
                self.assertTrue((context / 'cmd/server/main.go').is_file())
                contexts.append(context)
            if 'up' in command:
                observed.append(os.environ['SHOREBIRD_TEST_CONFIG_SHA'])
            return ''

        with patch.dict(os.environ), contextlib.redirect_stdout(io.StringIO()), \
                patch.object(self.app, 'docker', side_effect=docker), patch.object(self.app, 'check_ports'), \
                patch.object(self.app, 'wait_ready'):
            self.app.deploy(self.state, args)
            original = hashlib.sha256(selection.read_bytes()).hexdigest()
            selection.write_text(json.dumps({'audience': 'https://' + HOST, 'apps': {'fixture': {}}}))
            updated = hashlib.sha256(selection.read_bytes()).hexdigest()
            self.app.deploy(self.state, args)
        self.assertNotEqual(original, updated)
        self.assertEqual(len(set(contexts)), 2)
        self.assertTrue(stale.exists())
        self.assertFalse(any(context.exists() for context in contexts))
        self.assertEqual(observed, [original, updated])
        self.assertEqual(self.initialize(), project)
        labels[key] = updated
        compose.write_text(json.dumps(config))
        with self.assertRaises(self.app.DeployError):
            self.initialize()

    def test_wrong_host_and_missing_secrets_do_not_reset_state(self):
        self.initialize()
        with self.assertRaises(self.app.DeployError):
            self.initialize('other.example.org')
        for name in ('server.env', 'bootstrap.json', 'selection-v3.json', 'tls/server.key'):
            path = self.state / name
            backup = self.root / 'backup'
            path.rename(backup)
            with self.subTest(name=name), self.assertRaises(self.app.DeployError):
                self.initialize()
            self.assertFalse(path.exists())
            backup.rename(path)

    def test_insecure_or_unrelated_state_is_left_alone(self):
        self.state.chmod(0o755)
        with self.assertRaises(self.app.DeployError):
            self.initialize()
        self.state.chmod(0o700)
        existing = self.state / 'existing'
        existing.write_text('unrelated')
        with self.assertRaises(self.app.DeployError):
            self.initialize()
        self.assertEqual(list(self.state.iterdir()), [existing])
        self.assertEqual(existing.read_text(), 'unrelated')

    def test_changed_or_linked_secrets_are_rejected(self):
        self.initialize()
        path = self.state / 'server.env'
        backup = self.root / 'original.env'
        path.rename(backup)
        path.symlink_to(backup)
        with self.assertRaises(self.app.DeployError):
            self.initialize()
        path.unlink()
        backup.rename(path)
        path.write_text('changed')
        with self.assertRaises(self.app.DeployError):
            self.initialize()

    def test_initialized_database_cannot_be_silently_replaced(self):
        self.initialize()
        marker = self.state / 'database.ready'
        marker.touch(mode=0o600)
        database = self.state / 'data/shorebird.db'
        with self.assertRaises(self.app.DeployError):
            self.initialize()
        database.symlink_to(marker)
        with self.assertRaises(self.app.DeployError):
            self.initialize()


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Offline tests for the Bash installer. The fake Go tool never starts a server."""

import base64
import hashlib
import io
from itertools import product
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
BUILDER = 'build_public_test_server.sh'
WIZARD = 'public_test_server.sh'
PIN = base64.b64encode(bytes(range(32))).decode()
DEVELOPMENT = 'a0ZEK+btwcAvqSxqsi4jT7YFIVj9AecHhANwfESYE4w='
URL = 'https://updates.example.org'
MARKER = '\n#@PAYLOAD@\n'


def fixture(root, pins):
    """Record a tiny server gitlink, then dirty its worktree before bundling."""
    server = root / 'shorebird-server'
    scripts = root / 'scripts'
    scripts.mkdir(parents=True)
    for name in (BUILDER, WIZARD):
        shutil.copyfile(SCRIPTS / name, scripts / name)
    env = dict(os.environ, HOME=str(root), TMPDIR=str(root), GIT_CONFIG_NOSYSTEM='1',
               GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL='file',
               PATH=f'{scripts}{os.pathsep}{os.environ["PATH"]}')

    def git(repo, *args):
        return subprocess.check_output(
            ['git', '-C', repo, '-c', 'user.name=Fixture', '-c', 'user.email=test@example.org',
             *args], text=True, env=env).strip()

    files = {
        'Dockerfile': 'FROM scratch', 'go.mod': 'module github.com/shorebird-server',
        'go.sum': '', 'LICENSE-MIT': 'MIT', 'LICENSE-APACHE': 'Apache', 'VERSION': 'v1.2.3',
        'cmd/server/main.go': 'recorded', 'internal/version.go': 'recorded',
        'web/index.html': 'dashboard', 'web/js/app.js': 'app', 'web/css/style.css': 'css',
        'web/js/account.js': 'account', 'web/js/security.js': 'security',
        'signing/server-update.trusted-keys': pins,
        'signing/private.pem': 'must stay out', 'server.env': 'must stay out',
    }
    for name, data in files.items():
        path = server / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
    git(server, 'init', '-q')
    git(server, 'add', '.')
    git(server, 'commit', '-qm', 'server')
    revision = git(server, 'rev-parse', 'HEAD')
    git(root, 'init', '-q')
    git(root, 'update-index', '--add', '--cacheinfo', f'160000,{revision},shorebird-server')
    git(root, 'commit', '-qm', 'workspace')
    (server / 'web/index.html').write_text('dirty dashboard')
    (server / 'web/.env').write_text('must stay out')
    (server / 'cmd/server/main.go').write_text('dirty')
    (server / 'signing/server-update.trusted-keys').write_text(DEVELOPMENT)

    go = scripts / 'go'
    go.write_text("""#!/usr/bin/env bash
set -eu
if [[ "$*" == 'env GOVERSION' ]]; then echo go1.26.10; exit; fi
[[ $1 == build && $GOOS == linux && $CGO_ENABLED == 0 && $GOTOOLCHAIN == go1.26.10 ]]
[[ $(cat cmd/server/main.go) == recorded && ! -e server.env && ! -e signing/private.pem ]]
printf '%s\\n' "$GOARCH $*" >> "$HOME/go.log"
while [[ $1 != -o ]]; do shift; done
printf 'fixture %s' "$GOARCH" > "$2"
""")
    go.chmod(0o755)
    return env, revision


def build(root, env, output):
    return subprocess.run(['bash', root / 'scripts' / BUILDER, '--output', output],
                          cwd=root, env=env, capture_output=True, text=True, timeout=30)


@unittest.skipUnless(os.name == 'posix', 'requires a POSIX build host')
class PublicTestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.root = Path(scratch.name).resolve()
        cls.env, cls.revision = fixture(cls.root, f'# production\n{PIN}\n')
        cls.output = cls.root / 'deploy.sh'
        result = build(cls.root, cls.env, cls.output)
        if result.returncode:
            raise AssertionError(result.stderr)

    def test_pinned_binaries_dashboard_and_checksums(self):
        self.assertTrue(os.access(self.output, os.X_OK))
        checksum = hashlib.sha256(self.output.read_bytes()).hexdigest()
        self.assertEqual(self.output.with_suffix('.sh.sha256').read_text(),
                         f'{checksum}  deploy.sh\n')
        header, payload = self.output.read_text().split(MARKER)
        archive = base64.b64decode(''.join(payload.split()), validate=True)
        self.assertIn(f"SB_SHA256='{hashlib.sha256(archive).hexdigest()}'", header)
        self.assertIn(f"SB_REVISION='{self.revision}'", header)
        key_id = hashlib.sha256(base64.b64decode(PIN)).hexdigest()
        self.assertIn(f"SB_KEY_IDS='sha256:{key_id}'", header)
        calls = (self.root / 'go.log').read_text().splitlines()
        for arch in ('amd64', 'arm64'):
            call = next(line for line in calls if line.startswith(arch + ' '))
            self.assertIn(f'github.com/shorebird-server/internal/updater.TrustedKeys={PIN}', call)
            self.assertNotIn('DevelopmentTrust', call)
        with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as tar:
            files = {item.name: tar.extractfile(item).read() for item in tar if not item.isdir()}
            version = files.pop('VERSION').decode().strip()
            self.assertIn(f"SB_VERSION='{version}'", header)
            self.assertEqual(files, {
                'bin/shorebird-server-linux-amd64': b'fixture amd64',
                'bin/shorebird-server-linux-arm64': b'fixture arm64',
                'LICENSE-MIT': b'MIT', 'LICENSE-APACHE': b'Apache',
                'web/index.html': b'dashboard', 'web/js/app.js': b'app', 'web/css/style.css': b'css',
                'web/js/account.js': b'account', 'web/js/security.js': b'security',
            })

    @unittest.skipUnless(shutil.which('jq') and shutil.which('openssl'), 'requires jq and OpenSSL')
    def test_new_install_settings_and_manifest(self):
        # Exercise settings generation without starting a Linux service.
        functions, marker, _ = self.output.read_text().partition('\nmain "$@"\n')
        self.assertTrue(marker)
        script = functions + """
if ! command -v sha256sum >/dev/null; then
    sha256sum() { shasum -a 256 "$@"; }
fi
generate_tls() {
    mkdir "$1/tls"
    touch "$1/tls/"{ca.crt,roots.pem,server.crt,server.key}
}
state=$PWD runtime=$1 ingress=$2 database=sqlite port=18081 storage=storage
base_url=http://127.0.0.1:18081 email=admin@example.org automatic=false
host=updates.example.org authority=updates.example.org public_port=443
if [[ $ingress != http ]]; then base_url=https://$host; fi
write_settings "$state"
"""
        keys = set()
        for runtime, ingress in product(('manual', 'systemd', 'docker'), ('haproxy', 'caddy', 'http')):
            state = self.root / f'{runtime}-{ingress}'
            (state / 'bin').mkdir(parents=True)
            result = subprocess.run(['bash', '-c', script, 'installer', runtime, ingress],
                                    cwd=state, env=self.env, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, state.name)
            config = state / 'server.env'
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            settings = dict(line.split('=', 1) for line in config.read_text().splitlines())
            trusted = ingress == 'haproxy' and runtime != 'docker'
            self.assertEqual(settings.get('SERVER_TRUSTED_PROXY_IP'), '127.0.0.1' if trusted else None,
                             state.name)
            if ingress == 'haproxy':
                snippet = (state / 'haproxy.cfg').read_text()
                self.assertIn('http-request set-header X-Forwarded-For %[src]', snippet)
            key = settings['SMTP_MASTER_KEY']
            raw = base64.b64decode(key, validate=True)
            self.assertEqual(len(raw), 32)
            self.assertFalse(raw in keys or raw == base64.b64decode(settings['PATCH_SIGNING_MASTER_KEY'])
                             or raw == bytes.fromhex(settings['JWT_SECRET'])[:32])
            keys.add(raw)
            self.assertFalse(key.encode() in result.stdout + result.stderr)
            digest = hashlib.sha256(config.read_bytes()).hexdigest()
            self.assertIn(f'{digest}  server.env', (state / 'identities.sha256').read_text().splitlines())

    def email_wizard(self, *answers, **options):
        """Use real setup files, with no service manager, network or Linux host required."""
        if subprocess.call(['bash', '-c', '(( BASH_VERSINFO[0] >= 4 ))']):
            self.skipTest('email prompts require Bash 4+')
        functions = self.output.read_text().split('\nmain "$@"\n')[0]
        script = functions + """
state=$PWD
arch=amd64
if [[ $MODE == fresh ]]; then configure; exit; fi
if [[ $MODE == setup ]]; then
    mkdir bin web
    printf 'fixture' > bin/shorebird-server
    chmod 700 bin/shorebird-server
    printf 'dashboard' > web/index.html
    runtime=$RUNTIME ingress=http database=sqlite port=18081 storage=storage
    base_url=http://127.0.0.1:18081 email=first@example.org automatic=false
    write_settings "$state"
    exit
fi
uname() { if [[ $1 == -s ]]; then echo Linux; else echo x86_64; fi; }
flock() { :; }
runtime_requirements() { :; }
running() { [[ $MODE != stopped ]]; }
probe_backend() { :; }
backend_request() { [[ $1 == /auth/public-settings && $2 == --fail ]]; printf '%s' "$CAPABILITY"; }
verified_updater() { printf '%s' "$UPDATER"; }
mv() {
    if [[ $MODE == interrupt && $3 == */.admin-email.????????/identities.sha256 ]]; then
        return 1
    fi
    if [[ $MODE == retry && $3 == */.admin-email.pending/identities.sha256 ]]; then
        return 1
    fi
    command mv "$@"
}
main --state-dir "$state"
"""
        env = dict(self.env, MODE='change', RUNTIME='manual', DEFAULT_ADMIN_EMAIL='',
                   CAPABILITY='{"bootstrap_empty_only":true}', UPDATER='{}')
        env.update(options)
        return subprocess.run(['bash', '-c', script, str(self.output)], cwd=self.state, env=env,
                              input='\n'.join(answers) + '\n', text=True, timeout=10,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def test_fresh_default_email_suggestion_override_and_refusal(self):
        self.state = self.root
        prefix = ('manual', 'http', '', '', '')
        for suggestion, answer, expected in (
                ('', '', 'admin@localhost.test'),
                ('owner@example.org', '', 'owner@example.org'),
                ('owner@example.org', 'other+test@example.org', 'other+test@example.org')):
            result = self.email_wizard(*prefix, answer, '', 'n', MODE='fresh', DEFAULT_ADMIN_EMAIL=suggestion)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn(f'press Enter for {suggestion or "admin@localhost.test"}', result.stdout)
            self.assertIn(f'Default administrator (empty database only) {expected}', result.stdout)
            self.assertIn('Cancelled.', result.stdout)
        for invalid in ('a..b@example.org', 'a@-bad.org', 'no-domain', 'a@example.org\nSECRET=bad'):
            result = self.email_wizard(*prefix, MODE='fresh', DEFAULT_ADMIN_EMAIL=invalid)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Correct or unset DEFAULT_ADMIN_EMAIL', result.stdout)
            self.assertNotIn(invalid, result.stdout)
        result = self.email_wizard(*prefix, 'bad address', MODE='fresh')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('valid administrator email', result.stdout)
        self.assertFalse((self.state / 'server.env').exists())

    def test_change_default_email(self):
        if os.geteuid() == 0 or not all(shutil.which(t) for t in ('jq', 'openssl', 'sha256sum')) or \
                subprocess.call(['stat', '--version'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
            self.skipTest('requires an unprivileged user, jq, OpenSSL and GNU coreutils')
        files = ('server.env', 'deployment.json', 'identities.sha256', 'bootstrap.json')

        def snapshot():
            return {name: (self.state / name).read_bytes() for name in files}

        new = 'next+admin@example.org'
        for runtime in ('manual', 'docker'):
            self.state = self.root / f'change-{runtime}'
            self.state.mkdir(mode=0o700)
            setup = self.email_wizard(MODE='setup', RUNTIME=runtime)
            self.assertEqual(setup.returncode, 0, setup.stdout)
            original = snapshot()
            secret = json.loads(original['bootstrap.json'])['password']
            for answers, options, code, hint in (
                    (('',), {}, 0, 'unchanged'),
                    (('bad',), {}, 1, 'valid administrator email'),
                    ((new, 'n'), {}, 0, 'Cancelled.'),
                    ((new, 'y'), {'MODE': 'stopped'}, 1, 'Start this deployment'),
                    ((new, 'y'), {'CAPABILITY': '{}'}, 1, 'Upgrade the server'),
                    ((new, 'y'), {'CAPABILITY': '{"bootstrap_empty_only":"true"}'}, 1, 'Upgrade the server'),
                    ((new, 'y'), {'MODE': 'interrupt'}, 1, 'Restored the previous default email')):
                result = self.email_wizard('5', *answers, **options)
                self.assertEqual(result.returncode, code, result.stdout)
                self.assertIn(hint, result.stdout)
                self.assertNotIn(secret, result.stdout)
                self.assertTrue(snapshot() == original)
            if runtime == 'manual':
                result = self.email_wizard('5', new, 'y', UPDATER='{"journal_state":"trial"}')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('trial', result.stdout)
                self.assertTrue(snapshot() == original)
            for name, data in (
                    ('server.env', original['server.env'] + b'EXTRA=unexpected\n'),
                    ('deployment.json', original['deployment.json'].replace(b'first@', b'wrong@')),
                    ('identities.sha256', original['identities.sha256'].splitlines(keepends=True)[1])):
                (self.state / name).write_bytes(data)
                damaged = snapshot()
                result = self.email_wizard('5', new, 'y')
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(snapshot() == damaged)
                (self.state / name).write_bytes(original[name])
            result = self.email_wizard('5', new, 'y', DEFAULT_ADMIN_EMAIL='unrelated@example.org')
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('http://127.0.0.1:18081/account', result.stdout)
            self.assertIn(f'from first@example.org to {new}', result.stdout)
            self.assertIn('recreate the container' if runtime == 'docker' else 'service restart', result.stdout)
            self.assertNotIn(secret, result.stdout)
            expected = original.copy()
            for name in ('server.env', 'deployment.json'):
                expected[name] = expected[name].replace(b'first@example.org', new.encode())
            digest = hashlib.sha256(expected['server.env']).hexdigest().encode()
            expected['identities.sha256'] = digest + original['identities.sha256'][64:]
            self.assertTrue(snapshot() == expected)
            self.assertFalse(list(self.state.glob('.admin-email.*')))
            for name in files:
                self.assertEqual((self.state / name).stat().st_mode & 0o777, 0o600)
            self.check_email_rollback(original, expected, snapshot)

    def check_email_rollback(self, original, updated, snapshot):
        pending = self.state / '.admin-email.pending'
        names = ('server.env', 'identities.sha256', 'deployment.json')

        def prepare():
            pending.mkdir(mode=0o700)
            for name in names:
                (self.state / name).write_bytes(updated[name])
                (pending / name).write_bytes(original[name])
                (pending / name).chmod(0o600)

        def backups():
            return {p.name: p.read_bytes() for p in pending.iterdir()}

        for name, damage in (
                ('server.env', b'DEFAULT_ADMIN_EMAIL=first@example.org\n'),
                ('identities.sha256', original['identities.sha256'].splitlines(keepends=True)[0]),
                ('deployment.json', original['deployment.json'].replace(b'first@', b'wrong@')),
                ('server.env', None), ('identities.sha256', None), ('deployment.json', None),
                ('bootstrap.json', b'{}')):
            with self.subTest(rollback=name, missing=damage is None):
                prepare()
                path = (self.state if name == 'bootstrap.json' else pending) / name
                if damage is None:
                    path.unlink()
                else:
                    path.write_bytes(damage)
                live, saved = snapshot(), backups()
                result = self.email_wizard('5', '')
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn('Action [', result.stdout)
                self.assertTrue(snapshot() == live and backups() == saved)
                shutil.rmtree(pending)
                (self.state / 'bootstrap.json').write_bytes(original['bootstrap.json'])

        # A kill between renames bypasses EXIT. Recovery itself can also stop
        # between moves, leaving the remaining verified files for the next run.
        for restored in range(4):
            prepare()
            for name in names[:restored]:
                (pending / name).replace(self.state / name)
            if restored == 0:
                failed = self.email_wizard('5', '', MODE='retry')
                self.assertNotEqual(failed.returncode, 0, failed.stdout)
                self.assertEqual(set(backups()), set(names[1:]))
                self.assertTrue(snapshot()['server.env'] == original['server.env'])
            result = self.email_wizard('5', '')
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('Restored the previous default email', result.stdout)
            self.assertTrue(snapshot() == original)
            self.assertFalse(pending.exists())

    def test_syntax_reproducibility_and_no_overwrite(self):
        for script in (SCRIPTS / BUILDER, SCRIPTS / WIZARD, self.output):
            subprocess.run(['bash', '-n', script], check=True)
        copy = self.root / 'copy.sh'
        result = build(self.root, self.env, copy)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), copy.read_bytes())
        for existing in (copy, copy.with_suffix('.sh.sha256')):
            copy.unlink(missing_ok=True)
            copy.with_suffix('.sh.sha256').unlink(missing_ok=True)
            existing.write_text('existing')
            self.assertNotEqual(build(self.root, self.env, copy).returncode, 0)
            self.assertEqual(existing.read_text(), 'existing')

    def test_invalid_pins_fail_before_compilation(self):
        for index, pins in enumerate(('# empty', 'invalid', PIN + '\0', DEVELOPMENT, f'{PIN}\n{PIN}')):
            with self.subTest(index=index):
                root = self.root / f'bad-{index}'
                env, _ = fixture(root, pins)
                output = root / 'deploy.sh'
                result = build(root, env, output)
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stderr, 'key|pin')
                self.assertFalse((root / 'go.log').exists())
                self.assertFalse(output.exists())
                self.assertFalse(output.with_suffix('.sh.sha256').exists())

    def wizard_env(self):
        if sys.platform != 'linux' or os.geteuid() == 0:
            self.skipTest('the wizard requires a non-root Linux user')
        self.home = self.root / self._testMethodName
        self.home.mkdir(mode=0o700)
        self.state = self.home / '.local/share/shorebird-test'
        tools = self.home / 'tools'
        tools.mkdir()
        # Deliberately omit Python, Go, Docker, and service managers.
        for name in ('awk base64 bash cat chmod cmp cp curl cut date dirname env find flock grep '
                     'gzip head id install jq ln mkdir mktemp mv nohup openssl readlink realpath rm '
                     'sed sha256sum sort stat tail tar tr uname wc').split():
            path = shutil.which(name)
            if path:
                (tools / name).symlink_to(path)
        return dict(HOME=str(self.home), TMPDIR=str(self.home), PATH=str(tools), LC_ALL='C')

    def wizard(self, env, *answers, script=None):
        return subprocess.run(['bash', script or self.output], env=env, cwd=self.home,
                              input='\n'.join(answers) + '\n', text=True, timeout=10,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def test_cancel_default_native_install(self):
        env = self.wizard_env()
        result = self.wizard(env, '', '', '', URL, '', '', '', '', 'n')
        self.assertEqual(result.returncode, 0, result.stdout)
        for expected in ('Install and start', 'Runtime systemd, haproxy, loopback port 18081',
                         'Database sqlite, storage data/storage', f'Dashboard {URL}/dashboard',
                         f'API {URL}/api/v1', 'Updates via manual signed ZIP uploads'):
            self.assertIn(expected, result.stdout)
        self.assertFalse(self.state.exists())

    def test_cancel_docker_and_native_caddy(self):
        env = self.wizard_env()
        for runtime, answers, updates in (
            ('manual', ('y', 'n'), 'daily stable releases'),
            ('docker', ('n',), 'external Docker image replacement'),
        ):
            with self.subTest(runtime=runtime):
                result = self.wizard(env, runtime, 'caddy', '28081', URL + ':8443', 'sqlite',
                                     'files', 'test@example.org', *answers)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn(f'Runtime {runtime}, caddy, loopback port 28081', result.stdout)
                self.assertIn(f'Dashboard {URL}:8443/dashboard', result.stdout)
                self.assertIn(f'API {URL}:8443/api/v1', result.stdout)
                self.assertIn(f'Updates via {updates}', result.stdout)
                self.assertFalse(self.state.exists())

    def test_invalid_public_urls(self):
        env = self.wizard_env()
        for url in ('http://updates.example.org', URL + '/path', URL + ':65536',
                    'https://user@updates.example.org', 'https://bad..example.org'):
            with self.subTest(url=url):
                result = self.wizard(env, 'manual', 'caddy', '', url)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Public base URL', result.stdout)
                self.assertNotIn('Database [', result.stdout)
                self.assertNotIn('Input ended', result.stdout)
                self.assertFalse(self.state.exists())

    def test_unsafe_storage_and_ports(self):
        env = self.wizard_env()
        for port in ('443', '65536', '0.0.0.0:9876'):
            with self.subTest(port=port):
                result = self.wizard(env, 'manual', 'http', port)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Use a port', result.stdout)
        for storage in ('../files', '/tmp', 'shorebird.db'):
            with self.subTest(storage=storage):
                result = self.wizard(env, 'manual', 'http', '', 'sqlite', storage)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('folder name', result.stdout)
        self.assertFalse(self.state.exists())

    def test_legacy_state_is_untouched(self):
        env = self.wizard_env()
        self.state.mkdir(mode=0o700, parents=True)
        old = self.state / 'server.env'
        old.write_text('JWT_SECRET=legacy-fixture')
        result = self.wizard(env, 'status')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('legacy', result.stdout.lower())
        self.assertNotIn('legacy-fixture', result.stdout)
        self.assertEqual(list(self.state.iterdir()), [old])
        self.assertEqual(old.read_text(), 'JWT_SECRET=legacy-fixture')

    def test_postgres_socket_inputs(self):
        env = self.wizard_env()
        missing = self.wizard(env, 'manual', 'http', '', '3')
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn('Install psql', missing.stdout)
        (self.home / 'tools/psql').symlink_to(shutil.which('false'))
        directory = str(self.root)
        for answers, message in (
            (('docker', 'http', '', '3'), 'Choose a number from 1 through 2'),
            (('manual', 'http', '', '3', 'relative'), 'Use an existing absolute socket directory'),
            (('manual', 'http', '', '3', directory, '65536'), 'Use a PostgreSQL port'),
            (('manual', 'http', '', '3', directory, '5432'), 'No PostgreSQL socket'),
        ):
            with self.subTest(answers=answers):
                result = self.wizard(env, *answers)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stdout)
                self.assertNotIn('Storage directory', result.stdout)
                self.assertFalse(self.state.exists())

    def test_postgres_socket_preflight(self):
        env = self.wizard_env()
        directory = self.root / 'pg socket'
        directory.mkdir()
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.bind(str(directory / '.s.PGSQL.15432'))
        prefix = ('manual', 'http', '', 'socket', str(directory), '15432')
        psql = self.home / 'tools/psql'
        psql.write_text("""#!/usr/bin/env bash
set -eu
[[ -z ${PGPASSWORD+x} && -z ${PGHOSTADDR+x} && -z ${PGSERVICE+x} ]]
[[ $PGPASSFILE == /dev/null && $PGCONNECT_TIMEOUT == 5 ]]
[[ $1 == -X && $2 == -w && $3 == -h && $4 == */'pg socket' ]]
[[ $5 == -p && $6 == 15432 && $7 == -U && $8 == app_owner && $9 == -d ]]
[[ $* == *'ON_ERROR_STOP=1'* && $* == *rolsuper* ]]
case ${10} in
    denied) echo f ;;
    offline) echo 'private diagnostic' >&2; exit 2 ;;
    app_db) echo t ;;
    *) exit 1 ;;
esac
""")
        psql.chmod(0o755)
        env.update(PGPASSWORD='private password', PGHOSTADDR='192.0.2.1', PGSERVICE='unrelated')
        for answers, message in (
            (('app@host',), 'Use a PostgreSQL role'),
            (('app_owner', 'db?host=other'), 'Use a PostgreSQL database'),
            (('app_owner', 'denied'), 'PostgreSQL socket check failed'),
            (('app_owner', 'offline'), 'PostgreSQL socket check failed'),
        ):
            with self.subTest(answers=answers):
                result = self.wizard(env, *prefix, *answers)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stdout)
                self.assertNotIn('private diagnostic', result.stdout)
                self.assertNotIn('Storage directory', result.stdout)
                self.assertFalse(self.state.exists())
        result = self.wizard(env, *prefix, 'app_owner', 'app_db', 'files', '', '', 'n')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('Database socket, storage data/files', result.stdout)
        self.assertNotIn('PostgreSQL URL', result.stdout)
        self.assertNotIn('private password', result.stdout)
        self.assertFalse(self.state.exists())

    def test_corrupt_payload_fails_before_install(self):
        env = self.wizard_env()
        header, encoded = self.output.read_text().split(MARKER)
        damaged = self.home / 'damaged.sh'
        damaged.write_text(header + MARKER + ('A' if encoded[0] != 'A' else 'B') + encoded[1:])
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = str(sock.getsockname()[1])
        result = self.wizard(env, 'manual', 'http', port, 'sqlite', '', '', '', 'y', script=damaged)
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stdout, 'Invalid payload|payload SHA-256 mismatch')
        self.assertFalse(list(self.state.glob('*')))

    def test_occupied_port_fails_before_install(self):
        env = self.wizard_env()
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            sock.listen()
            port = str(sock.getsockname()[1])
            result = self.wizard(env, 'manual', 'http', port, 'sqlite', '', '', '', 'y')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'Port {port} is already in use', result.stdout)
        self.assertFalse(self.state.exists())

    def test_postgres_tty_does_not_echo_credentials(self):
        env = self.wizard_env()
        import pty
        import select
        import termios
        import time

        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        secret = b'postgres://fixture:password-for-tty@db.example.org/test'

        with subprocess.Popen(['bash', self.output], stdin=slave, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, cwd=self.home, env=env) as proc:
            try:
                os.write(master, b'manual\nhttp\n65536\n18080\npostgres\n')
                # Wait for read -s before sending the password, as a real user would.
                deadline = time.monotonic() + 5
                while termios.tcgetattr(slave)[3] & termios.ECHO:
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        self.fail('wizard did not disable terminal echo')
                    # A pending echo can block changes to terminal settings.
                    if select.select([master], [], [], .01)[0]:
                        os.read(master, 4096)
                os.write(master, secret + b'\n\n\n\nn\n')
                output, _ = proc.communicate(timeout=10)
                while select.select([master], [], [], 0)[0]:
                    output += os.read(master, 4096)
                self.assertNotIn(b'password-for-tty', output)
                self.assertEqual(proc.returncode, 0, output)
                self.assertEqual(output.count(b'Backend port'), 2)
                self.assertIn(b'Dashboard http://127.0.0.1:18080/dashboard', output)
                self.assertIn(b'API http://127.0.0.1:18080/api/v1', output)
                self.assertIn(b'Install and start', output)
                self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO)
                self.assertFalse(self.state.exists())
            finally:
                if proc.poll() is None:
                    proc.kill()


if __name__ == '__main__':
    unittest.main()

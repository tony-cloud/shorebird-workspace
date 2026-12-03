"""Use an already authenticated Parallels macOS guest for runtime observations."""

import os
import re
import shlex
import uuid

import p4_apple_lifecycle as apple

GUEST_SCRIPT = apple.TEMPLATE / 'macos/p4_guest.zsh'
STATE_DIR = re.compile(r'/private/tmp/p4-dalimaster-guest\.[A-Za-z0-9]{8}')
SSH_TARGET = re.compile(r'[a-zA-Z_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*')


class ParallelsDaliMaster(apple.DaliMaster):
    def __init__(self, run):
        super().__init__(run)
        self.guest_state = None
        self.forwarder = None
        self.current = None
        self.slots = {}

    def preflight_runtime(self):
        args = self.run.args
        self.ssh_target = args.apple_vm_ssh
        known = args.apple_vm_known_hosts
        port = args.apple_vm_ssh_port
        apple.need(SSH_TARGET.fullmatch(self.ssh_target) and known is not None and known.is_file() and
                   0 < known.stat().st_size <= 1024 * 1024 and 1 <= port <= 65535,
                   'Supply the guest SSH login and an independently verified known_hosts file')
        snapshot = self.run.work / 'guest-known-hosts'
        apple.need(re.fullmatch(r'/[A-Za-z0-9_./-]+', str(snapshot)),
                   'Use a work directory without whitespace or OpenSSH path expansions')
        flags = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY
        with os.fdopen(os.open(snapshot, flags, 0o600), 'wb') as output:
            output.write(known.read_bytes())
        opts = [
            '-F', '/dev/null', '-o', 'UserKnownHostsFile=' + str(snapshot),
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'StrictHostKeyChecking=yes',
            '-o', f'Port={port}',
            '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', '-o', 'ServerAliveInterval=5',
            '-o', 'ServerAliveCountMax=2',
        ]
        if args.apple_vm_ssh_key:
            apple.need(args.apple_vm_ssh_key.is_file() and not re.search(r'[%$\r\n]', str(args.apple_vm_ssh_key)),
                       'The existing guest SSH identity needs a literal local path')
            opts += ['-o', 'IdentitiesOnly=yes', '-i', str(args.apple_vm_ssh_key)]
        self.ssh_opts = opts
        self.guest_script = GUEST_SCRIPT.read_bytes()
        report = self.remote('preflight', capture=True, check=False).decode('ascii').strip().split('\t')
        apple.need(len(report) == 3 and report[0].isdigit() and
                   re.fullmatch(r'[0-9.]+', report[1]) and re.fullmatch(r'VirtualMac[0-9]+,[0-9]+', report[2]),
                   'Parallels runtime requires authenticated SSH, a foreground graphical guest login, '
                   'its local disk-backed home, and an absent DaliMaster app container')
        self.uid = int(report[0])
        return {'environment': 'Parallels macOS guest via pinned SSH',
                'uid': self.uid, 'macos_version': report[1], 'hardware_model': report[2],
                'ssh_port': port,
                'ssh_known_hosts_sha256': apple.sha256(snapshot)}

    def remote(self, operation, *values, capture=False, check=True):
        scope = [] if operation in ('preflight', 'create') else [self.guest_state, self.run_id]
        command = shlex.join(map(str, ['/bin/zsh', '-f', '-s', '--', operation, *scope, *values]))
        return self.run.command(
            'guest-' + operation, ['/usr/bin/ssh', '-T', *self.ssh_opts, self.ssh_target, command],
            input=self.guest_script, capture=capture, check=check, timeout=30,
        )

    def copy(self, path, name):
        apple.require(self.guest_state is not None and STATE_DIR.fullmatch(self.guest_state) and
                      re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*', name),
                      'Unsafe private Parallels guest transfer path')
        self.run.command('copy-private-guest-input', [
            '/usr/bin/scp', '-q', *self.ssh_opts, path, self.ssh_target + ':' + self.guest_state + '/' + name,
        ])

    def connect_runtime(self, port):
        if self.guest_state is None:
            state = self.remote('create', self.run_id, capture=True).decode('ascii').strip()
            apple.require(STATE_DIR.fullmatch(state), 'Guest did not create a private runtime directory')
            self.guest_state = state
            self.copy(self.run.tls['update-ca.pem'], 'update-ca.pem')
        apple.require(self.forwarder is None, 'Guest TLS forward is already running')
        self.guest_port = port
        self.forwarder = self.run.spawn('guest-loopback-forward', [
            '/usr/bin/ssh', '-NT', *self.ssh_opts, '-o', 'ExitOnForwardFailure=yes',
            '-R', f'127.0.0.1:{port}:127.0.0.1:{port}', self.ssh_target,
        ])

        def bound():
            apple.require(self.forwarder.poll() is None, 'The private Parallels reverse tunnel exited')
            return self.remote('check-listener', port, capture=True, check=False) == b'loopback\n'

        try:
            self.run.wait_for(bound, 25, 'Guest could not confirm an exclusive loopback reverse listener')
        except BaseException:
            self.run.stop(self.forwarder)
            self.forwarder = None
            raise

    def validate_runtime(self):
        apple.require(self.forwarder.poll() is None, 'The private Parallels reverse tunnel exited')
        data = self.remote('check-online', self.guest_port, capture=True)
        apple.require(apple.wire.decode(data, 8192).get('status') == 'ok',
                      'Guest could not verify and reach the forwarded private HTTPS endpoint')

    def disconnect_runtime(self):
        if self.forwarder is not None:
            self.run.stop(self.forwarder)
            self.forwarder = None
            self.run.wait_for(
                lambda: self.remote('check-offline', self.guest_port, capture=True, check=False) == b'closed\n',
                20, 'Owned guest TLS loopback endpoint is still reachable',
            )

    def install(self, app, initial=False):
        measured = self.verify_signed_app(app)
        slot = 'tampered' if app.parent.name == 'tampered' else 'original'
        if initial:
            apple.require(not self.remote('has-container', capture=True),
                          'Guest app container appeared before the first authorized launch')
            self.original = app
        if slot not in self.slots:
            archive = self.run.work / f'guest-{slot}.zip'
            try:
                self.run.command('archive-sealed-guest-app', [
                    '/usr/bin/ditto', '-c', '-k', '--keepParent', app, archive,
                ])
                checksum = apple.sha256(archive)
                self.copy(archive, slot + '.zip')
                self.remote('install', slot, checksum, self.profile_digest, apple.DEVELOPER_ID,
                            *self.guest_measurements(measured))
                self.run.event('verified-guest-app-transfer', slot=slot, archive_sha256=checksum, **measured)
            finally:
                archive.unlink(missing_ok=True)
            self.slots[slot] = measured
        else:
            apple.require(self.slots[slot] == measured, 'Signed publisher app changed after guest transfer')
        self.slot = slot
        self.app = app

    def owner(self):
        raw = self.remote('owner', self.group, self.run.app_id, capture=True).decode('ascii').strip()
        return raw if re.fullmatch(r'[0-9]+:[0-9]+', raw) else None

    def start(self, action):
        self.stop_app()
        if self.container_inode is not None:
            apple.require(self.owner() == self.container_inode, 'Guest DaliMaster container identity changed')
        nonce = uuid.uuid4().hex
        self.current = self.slot, nonce
        measured = self.slots[self.slot]
        self.remote('start', *self.current, self.group, self.run.app_id, action, apple.DEVELOPER_ID,
                    *self.guest_measurements(measured))
        pid = self.run.wait_for(
            lambda: self.guest_pid(), 15, 'Guest Aqua launch did not acquire an owned DaliMaster process',
        )
        self.run.event('verified-guest-app-launch', nonce=nonce, process_id=pid, **measured)
        return nonce, pid

    @staticmethod
    def guest_measurements(measured):
        return [measured[key] for key in ('executable_sha256', 'libusb_sha256', 'packaged_yaml_sha256')]

    def guest_pid(self):
        raw = self.remote('process', *self.current, capture=True).strip()
        apple.require(not raw or raw.isdigit(), 'Guest app launch had more than one matching process')
        return int(raw) if raw else None

    def owns_process(self, pid):
        return self.guest_pid() == pid

    def read_launch_log(self):
        return self.remote('observe', self.current[1], capture=True)

    def stop_app(self):
        if self.current is not None:
            self.remote('stop', *self.current)
            self.current = None

    def cleanup(self):
        if self.guest_state is None:
            return
        try:
            self.stop_app()
            if self.remote('has-container', capture=True):
                inode = self.owner()
                apple.require('original' in self.slots and inode is not None and
                              self.container_inode in (None, inode),
                              'Guest DaliMaster container ownership was not established')
                self.slot = 'original'
                raw, _ = self.read_observation(self.start('cleanup'), self.run.wait_for)
                self.stop_app()
                apple.require(self.confirm_cleanup(raw) and self.owner() == self.container_inode,
                              'Guest fixture Keychain cleanup did not complete')
                self.remote('remove-container', self.group, self.run.app_id, self.container_inode)
                self.run.event('owned-dalimaster-state-removed', uid=self.uid, bundle_id=apple.BUNDLE_ID,
                               app_group=self.group, run_id_sha256=apple.wire.H(self.run_id.encode()))
        finally:
            if self.current is None:
                self.remote('remove-scratch')
                self.guest_state = None
                self.slots.clear()

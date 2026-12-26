"""Publish and admit the native entry point for a signed Apple installation."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import tempfile

from apple_boot_data import MNT_IGNORE_OWNERSHIP, MNT_LOCAL, MNT_RDONLY, _mount, _mount_id


@dataclass(frozen=True)
class Deployment:
    scope: str
    platform: str

    @property
    def label(self) -> str:
        return 'signed-' + self.platform.lower()

    @property
    def identifier(self) -> str:
        return f'org.open-shorebird.{self.label}-cli'

    @property
    def layout(self) -> str:
        return f'shorebird-apple-{self.label}-v1'

    @property
    def record(self) -> str:
        return f'.shorebird-install/{self.label}.json'


IOS = Deployment('darwin-arm64-ios-arm64-aot-link', 'iOS')
MACOS = Deployment('darwin-arm64-macos-arm64-interpreter-full', 'macOS')
IDENTIFIER, SCOPE, RECORD = IOS.identifier, IOS.scope, IOS.record
MEMBERS = '.shorebird-install/members.tsv'
VERIFIER = 'bin/internal/shorebird_sdk_members.pl'
CLEAN = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'}


def deployment(scope: str) -> Deployment:
    for profile in (IOS, MACOS):
        if profile.scope == scope:
            return profile
    raise ValueError('Unknown signed Apple deployment scope')


def requirement(identity: str, *, scope: str = SCOPE) -> str:
    if not re.fullmatch('[A-F0-9]{40}', identity):
        raise ValueError('Expected the pinned Developer ID certificate SHA-1')
    return (f'anchor apple generic and identifier "{deployment(scope).identifier}" and certificate leaf[subject.OU] = "43FN6K7B4C" '
            'and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
            f'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf = H"{identity}"')


def _run(*command, tmp: Path | None = None) -> bytes:
    env = CLEAN if tmp is None else {**CLEAN, 'TMPDIR': str(tmp)}
    try:
        return subprocess.run(command, check=True, env=env, stdout=subprocess.PIPE).stdout
    except subprocess.CalledProcessError as exc:
        raise ValueError(f'Signed Apple command failed ({exc.returncode}): {command[0]}') from exc


def _directory(path: Path) -> None:
    if not path.is_absolute() or path.resolve(strict=True) != path or not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError(f'Expected a canonical absolute directory: {path}')


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f'Expected an unaliased regular file: {path}')
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def _signature(cli: Path, policy: str) -> None:
    # Without the leading '=', codesign probes the long requirement as a filename.
    _run('/usr/bin/codesign', '--verify', '--strict', '-R', '=' + policy, cli)


def verified_cli(root: Path, *, expected_sha256: str, expected_requirement: str, scope: str = SCOPE) -> Path:
    """Use only pins retained by the operator, never a receipt from the candidate."""
    profile = deployment(scope)
    match = re.search(r' H"([0-9A-F]{40})"\Z', expected_requirement)
    if (not match or expected_requirement != requirement(match[1], scope=scope)
            or not re.fullmatch('[0-9a-f]{64}', expected_sha256)):
        raise ValueError(f'Invalid signed {profile.platform} launcher pins')
    if not os.getuid() or os.geteuid() != os.getuid() or root.name != 'darwin-arm64' or not re.fullmatch(
            '[0-9a-f]{64}', root.parent.name):
        raise ValueError(f'Invalid signed {profile.platform} operator or install path')
    _directory(root)
    mount = root.parent.parent
    cli = mount / 'shorebird'
    fs = _mount(mount)
    if (fs.type_name != b'apfs' or fs.mounted_at != os.fsencode(mount)
            or fs.flags & (MNT_RDONLY | MNT_LOCAL | MNT_IGNORE_OWNERSHIP) != MNT_RDONLY | MNT_LOCAL
            or any(_mount_id(_mount(p)) != _mount_id(fs) for p in (root.parent, root, cli))):
        raise ValueError(f'Expected a read-only local APFS installation: {mount}')
    if not stat.S_ISREG(cli.lstat().st_mode) or _sha256(cli) != expected_sha256:
        raise ValueError(f'Invalid signed {profile.platform} launcher bytes: {cli}')
    _signature(cli, expected_requirement)
    return cli


def verify_install(root: Path, *paths: Path, expected_sha256: str, expected_requirement: str, scope: str = SCOPE) -> None:
    cli = verified_cli(root, expected_sha256=expected_sha256, expected_requirement=expected_requirement, scope=scope)
    _run(cli, '--verify-install', root, *paths)


def _pins(stage: Path, toolchain_id: str, identity: str, *, scope: str = SCOPE) -> dict[str, str]:
    """Bind the interpreter input separately since it verifies the rest of the inventory."""
    profile = deployment(scope)
    policy = requirement(identity, scope=scope)
    record = json.loads((stage / profile.record).read_bytes())
    if (not re.fullmatch('sha256:[a-f0-9]{64}', toolchain_id) or record['toolchain_id'] != toolchain_id
            or record['scope'] != scope or record['signing_identity'] != identity
            or record['build_uid'] != os.getuid() or record['layout'] != profile.layout):
        raise ValueError(f'Signed {profile.platform} deployment scope, account or identity mismatch')
    sdk = record['sdk_members_sha256']
    checked = {
        'SCOPE_SHA256': ('.shorebird-install/local-scope.json', record['scope_sha256']),
        'SDK_SHA256': (f'flutter/bin/internal/members/{sdk}.tsv', sdk),
        'CATALOG_SHA256': ('flutter/bin/internal/artifact-catalog.v4.json', record['catalog_sha256']),
    }
    pins = {
        'DEPLOYMENT_PATH': '/' + profile.record, 'VERIFIER_MODE': '--' + profile.label,
        'PLATFORM_NAME': profile.platform,
        'REQUIREMENT': policy, 'TOOLCHAIN': toolchain_id, 'MEMBERS_SHA256': _sha256(stage / MEMBERS),
        'DEPLOYMENT_SHA256': _sha256(stage / profile.record), 'VERIFIER_SHA256': _sha256(stage / VERIFIER),
    }
    for key, (relative, digest) in checked.items():
        if not re.fullmatch('[a-f0-9]{64}', digest) or _sha256(stage / relative) != digest:
            raise ValueError(f'Invalid signed {profile.platform} pin: {key}')
        pins[key] = digest
    # Do not sign a newly substituted verifier even if the rest of the tree is intact.
    with (stage / MEMBERS).open('rb') as rows:
        verifier = [row.split(b'\t') for row in rows if row.endswith(b'\t' + VERIFIER.encode() + b'\n')]
    if (len(verifier) != 1 or len(verifier[0]) != 4 or verifier[0][0] not in (b'F', b'X')
            or verifier[0][2] != pins['VERIFIER_SHA256'].encode()):
        raise ValueError(f'Signed {profile.platform} verifier disagrees with the installed inventory')
    return pins


def _compile(tmp: Path, cli: Path, pins: dict[str, str]) -> None:
    header = tmp / 'pins.h'
    header.write_text(''.join(f'#define {key} {json.dumps(value)}\n' for key, value in pins.items())
                      + f'#define BUILD_UID {os.getuid()}u\n', encoding='ascii')
    _run('/usr/bin/clang', '-arch', 'arm64', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
         '-fstack-protector-strong', '-include', header, Path(__file__).resolve().with_suffix('.c'),
         '-framework', 'CoreFoundation', '-framework', 'Security', '-o', cli, tmp=tmp)


def _move_stage(source: Path, target: Path) -> None:
    # macOS requires write access to the directory when rename changes its parent.
    source.chmod(0o755)
    try:
        source.rename(target)
    except BaseException:
        source.chmod(0o555)
        raise
    target.chmod(0o555)


def publish(stage: Path, *, identity: str, mount: Path, toolchain_id: str, output: Path,
            scope: str = SCOPE) -> Path:
    """Install a fresh image. The caller retains ownership of stage, even on failure."""
    profile = deployment(scope)
    if not os.getuid() or os.geteuid() != os.getuid():
        raise ValueError(f'Use the non-root {profile.platform} build account')
    _directory(stage)
    _directory(output)
    _directory(mount.parent)
    if mount.is_symlink() or (mount.exists() and (os.path.ismount(mount) or any(mount.iterdir()))):
        raise ValueError(f'Provide a fresh mountpoint for the signed {profile.platform} image')
    image = output / f'{profile.label}.dmg'
    receipt = output / f'{profile.label}-receipt.json'
    if any(os.path.lexists(path) for path in (image, receipt)):
        raise ValueError(f'Signed {profile.platform} deployment already exists')
    pins = _pins(stage, toolchain_id, identity, scope=scope)
    relative = Path(toolchain_id[7:]) / 'darwin-arm64'
    root = mount / relative
    with tempfile.TemporaryDirectory(prefix=f'.{profile.label}-', dir=output) as directory:
        tmp = Path(directory)
        source = tmp / 'image'
        (source / relative.parent).mkdir(parents=True)
        cli = source / 'shorebird'
        _compile(tmp, cli, pins)
        _run('/usr/bin/codesign', '--force', '--options', 'runtime', '--sign', identity, '--timestamp=none',
             '--identifier', profile.identifier, cli, tmp=tmp)
        _signature(cli, pins['REQUIREMENT'])
        cli_sha = _sha256(cli)
        _move_stage(stage, source / relative)
        try:
            _run('/usr/bin/hdiutil', 'create', '-fs', 'APFS', '-format', 'UDRO', '-volname', 'Shorebird' + profile.platform.upper(),
                 '-srcfolder', source, image, tmp=tmp)
        finally:
            _move_stage(source / relative, stage)
    image_sha = _sha256(image)
    attached = plistlib.loads(_run('/usr/bin/hdiutil', 'attach', '-readonly', '-owners', 'on', '-nobrowse',
                                   '-noautoopen', '-mountpoint', mount, '-plist', image, tmp=output))
    devices = [entry['dev-entry'] for entry in attached['system-entities'] if entry.get('mount-point') == str(mount)]
    if len(devices) != 1 or _mount(mount).mounted_from != os.fsencode(devices[0]):
        raise ValueError('Disk image did not attach at the requested mountpoint')
    try:
        verify_install(root, expected_sha256=cli_sha, expected_requirement=pins['REQUIREMENT'], scope=scope)
        document = {
            'cli_sha256': cli_sha, 'cli_requirement': pins['REQUIREMENT'], 'image_sha256': image_sha,
            'members_sha256': pins['MEMBERS_SHA256'], 'deployment_sha256': pins['DEPLOYMENT_SHA256'],
            'cli': str(mount / 'shorebird'), 'managed_install': str(root),
        }
        with os.fdopen(os.open(receipt, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as stream:
            json.dump(document, stream, sort_keys=True, separators=(',', ':'))
    except BaseException:
        # A disappearing mount must not cause us to detach another operator's device.
        if mount.exists() and _mount(mount).mounted_from == os.fsencode(devices[0]):
            _run('/usr/bin/hdiutil', 'detach', devices[0], tmp=output)
        raise
    return root

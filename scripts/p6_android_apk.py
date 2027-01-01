"""Build and verify the disposable P4 Android host and paid AOT images offline."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
from urllib.parse import unquote, urlsplit
import zipfile

import hardened_lifecycle as lifecycle
import p4_lifecycle as p4
from p4_lifecycle import PACKAGE, VERSION, digest, require, write_private

FLUTTER = p4.ROOT / 'flutter'
ENGINE = 'lib/arm64-v8a/libflutter.so'
BASE = 'lib/arm64-v8a/libapp.so'
ASSETS = 'assets/flutter_assets/'
SCOPE = 'shorebird_release_scope_android_aarch64.json'
# These are the release compiler inputs for the 3.50.4 Android ARM64 fixture.
FRONTEND_SHA = '9485e07109e812dedebf0a0db4dc9ae55204429950087f04776008cec4556cb6'
GEN_SNAPSHOT_SHA = '42771bec819a5b773556fbbec0d552155858303b6fe6f9a622038fd0e5f46d15'
PLATFORM_SHA = 'c12e9cf2bed890f47f174980fbbd752350fad70e7993dfca3ba8bfbbe8b90183'


@dataclass(frozen=True)
class Apk:
    apk: Path
    base: Path
    paid: Path
    paid_second: Path
    engine: Path
    yaml: Path
    manifest_sha256: str
    keystore: Path
    password: Path
    signer_sha256: str
    verifier: Path


def local(path):
    """Reject links before opening a cache member or following a package URI."""
    root = p4.ROOT
    device = root.stat().st_dev
    while root != root.parent and root.parent.stat().st_dev == device:
        root = root.parent
    require(path.is_relative_to(root) and '..' not in path.parts and
            all(p.casefold() != 'application support' for p in path.parts), 'Expected an absolute local input')
    for part in path.relative_to(root).parts:
        root /= part
        entry = root.lstat()
        require(entry.st_dev == device and not stat.S_ISLNK(entry.st_mode), 'Linked or external build input')
    return path


def packages(path, name):
    config = json.loads(local(path).read_bytes())
    entries = config['packages']
    require(config['configVersion'] == 2 and isinstance(entries, list), 'Expected Dart package config v2')
    roots = {}
    for entry in entries:
        uri = urlsplit(entry['rootUri'])
        require(uri.scheme == 'file' and not uri.netloc and not uri.query and not uri.fragment and
                entry['packageUri'] == 'lib/' and entry['name'] not in roots, 'Invalid offline package URI')
        root = local(Path(unquote(uri.path)))
        roots[entry['name']] = root
        # Asset-only dependencies such as flutter_template_images have no lib/.
        lib = root / 'lib'
        require(not lib.is_symlink() and (not lib.exists() or
                (local(lib).is_dir() and not any(p.is_symlink() for p in lib.rglob('*')))),
                'Linked Dart package source')
    require(roots.get(name) == FLUTTER / 'packages' / name, 'Unexpected Flutter package source')


def inputs(run):
    security = json.loads(local(run.fixture / 'toolchain_security.json').read_bytes())
    manifest = json.loads(local(run.fixture / 'manifest.json').read_bytes())
    toolchain = security['toolchain_id']
    require(security['schema'] == 'open-shorebird.toolchain-security' and
            security['contract_version'] == 2 and security['security_profile'] == 'hardened' and
            security['development_exceptions'] is False and manifest['testing_only'] is True and
            type(security['min_delegations_version']) is int and security['min_delegations_version'] > 0 and
            re.fullmatch('sha256:[0-9a-f]{64}', toolchain) and manifest['toolchain_id'] == toolchain and
            all(run.selected.get(k) == security[k] for k in (
                'toolchain_id', 'security_profile', 'release_root', 'min_delegations_version')) and
            p4.b64(local(run.trust / 'p4-root.json').read_bytes()) == security['release_root'],
            'Expected the selected hardened fixture and matching disposable trust')
    require(local(run.dart_sdk / 'revision').read_text().strip() == manifest['gitlinks']['dart-sdk'],
            'Dart SDK differs from the Android fixture')
    version = '1.0.0-sb.' + toolchain.split(':')[1]
    require(manifest['maven_version'] == version, 'Maven toolchain identity mismatch')
    checksums = {}
    for line in local(run.fixture / 'SHA256SUMS').read_text().splitlines():
        sha, name = line.split('  ', 1)
        require(name not in checksums and re.fullmatch('[0-9a-f]{64}', sha), 'Invalid fixture checksum')
        checksums[name] = sha

    def member(name):
        path = local(run.fixture / name)
        require(checksums.get(name) == digest(path), 'Android fixture member differs from checksum')
        return path

    member('manifest.json')
    member('toolchain_security.json')

    def jar(name):
        return member(f'download.flutter.io/io/flutter/{name}/{version}/{name}-{version}.jar')

    return security, manifest['libflutter_sha256'], jar('arm64_v8a_release'), jar('flutter_embedding_release')


def validate_source(run):
    settings = p4.source_settings(run.app_id, run.origin, local(run.tls['update-ca.der']).read_bytes())
    source = local(run.project / 'shorebird.yaml').read_bytes()
    endpoint = re.fullmatch(r'https://127\.0\.0\.1:([1-9][0-9]{0,4})', run.origin)
    require(endpoint and int(endpoint[1]) <= 65535 and
            p4.wire._compiled_yaml(source) in (settings, {**settings, 'selection_protocol': 3}),
            'Fixture source policy differs from the current local service')
    require(local(run.project / 'lib/main.dart').read_bytes() == local(p4.FIXTURE / 'lib/main.dart').read_bytes(),
            'Expected the P4 live app source')
    account = local(run.project / 'lib/account_config.dart')
    expected = {
        'accountUrl': run.origin + p4.BIND, 'accountSession': run.account_session,
        'accountCa': p4.b64(local(run.tls['update-ca.pem']).read_bytes()),
    }
    lines = account.read_text().splitlines()
    require(account.stat().st_mode & 0o077 == 0 and len(lines) == 4 and
            lines[0] in ('const androidUpdateDiagnostics = true;', 'const androidUpdateDiagnostics = false;') and
            all(f'const {name} = {json.dumps(value)};' in lines for name, value in expected.items()),
            'Account configuration differs from the current session')
    return source


def arm64(path):
    with path.open('rb') as stream:
        header = stream.read(20)
    require(header[:6] == b'\x7fELF\x02\x01' and header[16:20] == b'\x03\x00\xb7\x00',
            'Expected an ARM64 ELF shared object')


def compile_aot(run, work, command):
    dart = local(run.dart_sdk / 'bin/dartaotruntime')
    frontend = local(run.dart_sdk / 'bin/snapshots/frontend_server_aot.dart.snapshot')
    snapshot = local(run.payload / 'tools/gen_snapshot')
    sdk = local(run.payload / 'flutter_patched_sdk_product')
    require(digest(frontend) == FRONTEND_SHA and digest(snapshot) == GEN_SNAPSHOT_SHA and
            digest(local(sdk / 'platform_strong.dill')) == PLATFORM_SHA, 'Unexpected Android AOT compiler inputs')
    packages(run.app_packages, 'flutter')

    def compile_content(content):
        directory = work / content
        directory.mkdir()
        output = directory / 'libapp.so'
        dill = directory / 'app.dill'
        command(f'compile-{content}', dart, frontend, '--sdk-root', f'{sdk}/', '--target=flutter',
                '--no-print-incremental-dependencies', '-Ddart.vm.product=true', '-Ddart.vm.profile=false',
                f'-DP4_CONTENT={content}', '--aot', '--tfa', '--target-os', 'android', '--packages',
                run.app_packages, '--output-dill', dill, run.project / 'lib/main.dart')
        command(f'snapshot-{content}', snapshot, '--deterministic', '--snapshot_kind=app-aot-elf',
                f'--elf={output}', '--strip', dill)
        arm64(output)
        dill.unlink()
        return output

    images = tuple(compile_content(content) for content in ('base', 'paid-first', 'paid-second'))
    require(len({digest(path) for path in images}) == 3, 'Expected three distinct Android AOT images')
    return images


def compiler_classpath(cache):
    # The compiler runs on the JDK. Only the embedding's runtime jars go to D8.
    modules = [('org.jetbrains.kotlin', name, '2.2.21') for name in (
        'kotlin-compiler-embeddable', 'kotlin-script-runtime', 'kotlin-reflect',
        'kotlin-stdlib', 'kotlin-daemon-embeddable')]
    modules.extend([('org.jetbrains.kotlinx', 'kotlinx-coroutines-core-jvm', '1.8.0'),
                    ('org.jetbrains', 'annotations', '23.0.0')])
    jars = []
    for group, artifact, version in modules:
        directory = local(cache / group / artifact / version)
        candidates = [p / f'{artifact}-{version}.jar' for p in directory.iterdir()
                      if not p.is_symlink() and p.is_dir()]
        matches = [p for p in candidates if not p.is_symlink() and p.is_file()]
        require(len(matches) == 1, 'Expected one Kotlin compiler dependency')
        jars.append(local(matches[0]))
    return os.pathsep.join(map(str, jars))


def android_host(run, work, embedding, command):
    platform = local(run.sdk / 'platforms/android-36/android.jar')
    deps = local(FLUTTER / 'engine/src/flutter/third_party/android_embedding_dependencies/lib')
    jars = [embedding, *(local(p) for p in sorted(deps.glob('*.jar')))]
    resources = [local(p) for p in sorted(local(run.android_resources).glob('*.zip'))]
    names = [p.stem for p in resources]
    require({'androidx.core', 'androidx.window'} <= set(names) and
            all(re.fullmatch(r'androidx[.a-z0-9_]+', name) for name in names), 'Missing AndroidX resources')
    generated, classes, dex = (work / name for name in ('gen', 'classes', 'dex'))
    for directory in (generated, classes, dex):
        directory.mkdir()
    manifest = work / 'AndroidManifest.xml'
    manifest.write_bytes(local(Path(__file__).with_suffix('.xml')).read_bytes())
    package = work / 'unsigned.apk'
    command('link-android-resources', run.build_tools / 'aapt2', 'link', '--auto-add-overlay', '-o', package,
            '-I', platform, '--manifest', manifest, '--java', generated, '--extra-packages', ':'.join(names),
            *(arg for p in resources for arg in ('-R', p)))
    # FlutterActivity invokes this class even for an app without plugins.
    (generated / 'GeneratedPluginRegistrant.java').write_text(
        'package io.flutter.plugins;\npublic final class GeneratedPluginRegistrant {\n'
        '  public static void registerWith(io.flutter.embedding.engine.FlutterEngine engine) {}\n}\n')
    classpath = os.pathsep.join(map(str, jars))
    command('compile-android-resources', run.java_home / 'bin/javac', '-Xlint:-options', '-source', '8',
            '-target', '8', '-bootclasspath', platform, '-classpath', classpath, '-d', classes,
            *sorted(generated.rglob('*.java')))
    command('compile-p4-activity', run.java_home / 'bin/java', '-cp', compiler_classpath(run.kotlinc),
            'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler', '-no-stdlib', '-no-reflect', '-no-jdk',
            '-jvm-target', '1.8', '-classpath', f'{platform}:{classpath}', '-d', classes,
            local(p4.FIXTURE / 'android/MainActivity.kt'))
    require((classes / PACKAGE.replace('.', '/') / 'MainActivity.class').is_file(), 'P4 activity missing')
    command('dex-p4-activity', run.build_tools / 'd8', '--release', '--min-api', '26', '--lib', platform,
            '--output', dex, *sorted(classes.rglob('*.class')), *jars)
    require((dex / 'classes.dex').is_file(), 'P4 dex missing')
    return package, jars, dex


def signer(run, work, command):
    keystore, password = work / 'p4-apk.p12', work / 'apk-password'
    write_private(password, secrets.token_urlsafe(24).encode() + b'\n')
    common = ['-keystore', keystore, '-storepass:file', password, '-alias', 'p4-live']
    keytool = run.java_home / 'bin/keytool'
    command('generate-apk-signer', keytool, '-genkeypair', '-storetype', 'PKCS12', *common,
            '-keypass:file', password, '-keyalg', 'RSA', '-keysize', '3072', '-validity', '30',
            '-dname', 'CN=P4 Live Fixture')
    keystore.chmod(0o600)
    der = command('read-apk-signer', keytool, '-exportcert', *common)
    require(len(der) > 500 and der[0] == 0x30, 'Missing APK signer certificate')
    return keystore, password, hashlib.sha256(der).hexdigest()


def offline_flutter(run, work, env):
    packages(run.flutter_packages, 'flutter_tools')
    argv = [local(run.dart_sdk / 'bin/dart'), f'--packages={run.flutter_packages}',
            local(Path(__file__).with_suffix('.dart'))]
    verifier = work / 'verify-flutter'
    # Pass only the requested policy and the isolated tool environment. The
    # distribution verifier never receives the manifest signing key or session.
    launch = ['/usr/bin/env', '-i', *(f'{k}={v}' for k, v in env.items() if not k.startswith('SHOREBIRD_'))]
    expected = ' '.join(f'{k}="${{{k}:?}}"' for k in env if k.startswith('SHOREBIRD_'))
    verifier.write_text(
        '#!/bin/sh\nset -eu\n'
        '[ "$#" -ge 3 ] && [ "$1" = --no-version-check ] && [ "$2" = shorebird-verify-artifact ] || exit 64\n'
        f'shift\nexec {shlex.join(launch)} {expected} {shlex.join(map(str, argv))} "$@"\n')
    verifier.chmod(0o700)
    return argv, verifier


def sign_policy(run, work, command, argv, source, engine_jar, base, certificate):
    key = local(run.trust / 'keys/build-manifest-1.pem')
    require(key.is_file() and key.stat().st_mode & 0o077 == 0, 'Expected a private disposable manifest key')
    assets = work / 'flutter_assets'
    assets.mkdir()
    write_private(assets / 'shorebird.yaml', source)
    (assets / 'AssetManifest.bin').write_bytes(b'\x0d\x00')
    (assets / 'FontManifest.json').write_bytes(b'[]')
    scope = dict(app_id=run.app_id, release_version=VERSION, platform='android', arch='aarch64',
                 base_artifact_hash=digest(base), host_abi_hash=None, runtime_profile='native-aot')
    selection = work / 'native-selection.json'
    selection.write_text(json.dumps(dict(
        version=1, mode='sealed', app_id=run.app_id, release_version=VERSION, platform='android',
        arches=['aarch64'], entries=[dict(scope=scope, original_baseline_path=str(base))])))
    command('sign-android-policy', *argv, 'sign', assets, extra=dict(
        SHOREBIRD_NATIVE_SELECTION_MANIFEST=str(selection), SHOREBIRD_SELECTION_PROTOCOL='3',
        SHOREBIRD_BUILD_MANIFEST_SIGNING_KEY=str(key),
        SHOREBIRD_RELEASE_TRUST=str(local(run.trust / 'p4-release-trust.json')),
        SHOREBIRD_BUILD_MANIFEST_RECORD_DIR=str(work / 'records'),
        SHOREBIRD_ANDROID_SIGNING_CERT_SHA256=certificate,
        SHOREBIRD_ANDROID_ENGINE_JARS=json.dumps([str(engine_jar)]),
        SHOREBIRD_ANDROID_ENGINE_STRIP=str(run.llvm_strip)))
    record, = (work / 'records').glob('build-manifest-*.json')
    manifest, = json.loads(record.read_bytes())['build_manifests']
    require(re.fullmatch('[0-9a-f]{64}', manifest['manifest_sha256']) and
            record.name == f"build-manifest-{manifest['manifest_sha256']}.json" and
            json.loads((assets / SCOPE).read_bytes()) == scope, 'Inconsistent signed Android scope')
    return assets, scope, manifest


def package_host(run, work, command, host, artifacts):
    package, jars, dex = host
    contents = {BASE: artifacts.base, ENGINE: artifacts.engine}
    contents.update({ASSETS + p.name: p for p in artifacts.yaml.parent.iterdir()})
    contents.update({p.name: p for p in dex.glob('*.dex')})
    with zipfile.ZipFile(package, 'a') as apk:
        for name, path in contents.items():
            apk.write(path, name)
        for jar in jars:
            with zipfile.ZipFile(jar) as dep:
                for name in dep.namelist():
                    if name.startswith('META-INF/services/') and not name.endswith('/'):
                        require(name not in apk.namelist(), 'Duplicate Android service provider')
                        apk.writestr(name, dep.read(name))
    aligned = work / 'aligned.apk'
    command('align-android-package', run.build_tools / 'zipalign', '-P', '16', '4', package, aligned)
    command('sign-android-package', run.build_tools / 'apksigner', 'sign', '--ks', artifacts.keystore,
            '--ks-key-alias', 'p4-live', '--ks-pass', f'file:{artifacts.password}', '--v4-signing-enabled',
            'false', '--out', artifacts.apk, aligned)
    command('verify-apk-alignment', run.build_tools / 'zipalign', '-c', '-P', '16', '4', artifacts.apk)
    badging = command('check-apk-badging', run.build_tools / 'aapt2', 'dump', 'badging', artifacts.apk)
    require(f"launchable-activity: name='{PACKAGE}.MainActivity'".encode() in badging and
            b"uses-permission: name='android.permission.INTERNET'" in badging and
            b'application-debuggable' not in badging, 'Invalid P4 activity, permissions or release mode')
    verify_contents(artifacts.apk, contents)
    package.unlink()
    aligned.unlink()


def verify_contents(path, contents):
    with zipfile.ZipFile(path) as apk:
        names = apk.namelist()
        require(len(set(names)) == len(names) and {n for n in names if n.endswith('.so')} == {BASE, ENGINE},
                'Expected one ARM64 runtime and app without duplicate APK members')
        for name, source in contents.items():
            with apk.open(name) as member:
                require(hashlib.file_digest(member, 'sha256').hexdigest() == digest(source),
                        'Packaged bytes differ from signed build inputs')


def verify_report(output, artifacts, scope, manifest):
    release = lifecycle.release_facts(artifacts.yaml.read_bytes())
    lifecycle.verify_artifact_report(output, stage='final-host', platform='android', release=release,
                                     record_manifest=artifacts.manifest_sha256, target_arches=['aarch64'])
    report = json.loads(output.strip().splitlines()[-1])
    signer = report['distribution']
    require(signer.get('package') == PACKAGE and signer.get('version_code') == '1' and
            signer.get('evidence') == 'apk-signing' and signer.get('signer_sha256') == [artifacts.signer_sha256] and
            report['modules'] == manifest['modules'] and report['publication_targets'] == [dict(
                manifest_sha256=artifacts.manifest_sha256, compiled_yaml_sha256=digest(artifacts.yaml),
                scope=scope, baseline_sha256=digest(artifacts.base))], 'Final APK signer, baseline or scope differs')


def build(run):
    """Return verified local artifacts. The driver owns the private work tree."""
    security, engine_hash, engine_jar, embedding = inputs(run)
    source = validate_source(run)
    work = local(run.work) / 'android-apk'
    work.mkdir(mode=0o700)
    home, tmp = work / 'home', work / 'tmp'
    home.mkdir()
    tmp.mkdir()
    env = dict(HOME=str(home), CFFIXED_USER_HOME=str(home), TMPDIR=str(tmp), TMP=str(tmp), TEMP=str(tmp), CI='true',
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1',
               DART_SUPPRESS_ANALYTICS='true', FLUTTER_SUPPRESS_ANALYTICS='true', FLUTTER_ROOT=str(FLUTTER),
               ANDROID_HOME=str(run.sdk), JAVA_HOME=str(run.java_home), PATH=f'{run.java_home}/bin:/usr/bin:/bin',
               JAVA_TOOL_OPTIONS=shlex.join([f'-Duser.home={home}', f'-Djava.io.tmpdir={tmp}', '-XX:-UsePerfData']),
               SHOREBIRD_SECURITY_PROFILE='hardened', SHOREBIRD_TOOLCHAIN_ID=security['toolchain_id'],
               SHOREBIRD_RELEASE_ROOT=security['release_root'],
               SHOREBIRD_RELEASE_MIN_DELEGATIONS_VERSION=str(security['min_delegations_version']))

    def command(step, *args, extra=None):
        return run.command(step, list(args), cwd=work, env={**env, **(extra or {})}, capture=True, timeout=240)

    # LLVM dispatches on argv[0], so keep the name of the NDK's local link.
    strip = run.llvm_strip
    local(strip.parent)
    require(strip.name == 'llvm-strip' and (not strip.is_symlink() or os.readlink(strip) == 'llvm-objcopy'),
            'Expected the NDK llvm-strip entry point')
    local(strip.parent / 'llvm-objcopy' if strip.is_symlink() else strip)
    raw, engine = work / 'raw.so', work / 'libflutter.so'
    with zipfile.ZipFile(engine_jar) as jar:
        require(jar.namelist().count(ENGINE) == 1, 'Missing or duplicate ARM64 engine')
        raw.write_bytes(jar.read(ENGINE))
    require(digest(raw) == engine_hash, 'Engine differs from fixture manifest')
    command('strip-android-engine', strip, '--strip-unneeded', '-o', engine, raw)
    arm64(engine)
    raw.unlink()
    host = android_host(run, work, embedding, command)
    base, paid, paid_second = compile_aot(run, work, command)
    keystore, password, certificate = signer(run, work, command)
    argv, verifier = offline_flutter(run, work, env)
    assets, scope, manifest = sign_policy(run, work, command, argv, source, engine_jar, base, certificate)
    result = Apk(work / 'p4-live.apk', base, paid, paid_second, engine, assets / 'shorebird.yaml',
                 manifest['manifest_sha256'], keystore, password, certificate, verifier)
    package_host(run, work, command, host, result)
    before = digest(result.apk)
    output = command('verify-final-host', verifier, '--no-version-check', 'shorebird-verify-artifact',
                     '--platform=android', '--stage=final-host', '--target-arch=aarch64',
                     f'--record-manifest={result.manifest_sha256}', f'--artifact={result.apk}')
    verify_report(output.decode(), result, scope, manifest)
    require(digest(result.apk) == before, 'APK changed while verifying')
    return result

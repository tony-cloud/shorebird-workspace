"""Bind the Apple signing certificate and verify the frozen R2 compatibility changes."""

from __future__ import annotations

from contextlib import ExitStack
from hashlib import sha256
import io
import os
from pathlib import Path
import re
import stat
import zipfile

from artifact_routes import BOOTSTRAP_SOURCES


IDENTITY_TOKEN = b'__SHOREBIRD_SIGNED_IOS_IDENTITY__'
IDENTITY_FILES = (
    'bin/internal/shorebird_bootstrap.sh',
    'flutter/bin/internal/shorebird_bootstrap.sh',
    'packages/shorebird_cli/lib/src/shorebird_apple_boot_mount.dart',
    'flutter/packages/flutter_tools/lib/src/shorebird/shorebird_apple_boot_mount.dart',
    'flutter/packages/flutter_tools/bin/shorebird_podhelper.rb',
)
RELEASER = 'packages/shorebird_cli/lib/src/commands/release/ios_releaser.dart'
# The approved CLI requires a signed distribution IPA, including for staged releases.
SIGNED_RELEASE_SHA256 = '990995538b79a2590c861f96dfa0743f86100bec72961dfdc72828956c34efca'
_R2_RELEASE_SHA256 = 'd5a894d6901302540f6180c7e3348288aa36f634618e8f42f08fd1c6bbd400c7'


class OverlayError(ValueError):
    pass


def signed_release_sha256(source_digest):
    # R2 predates the issue URL changes in the integrated CLI.
    return _R2_RELEASE_SHA256 if source_digest == _R2_ARCHIVE else SIGNED_RELEASE_SHA256


def _sources(source_archive, expected_sha256, catalog):
    pins = [item for item in catalog['artifacts'] if item['path'] == BOOTSTRAP_SOURCES]
    if len(pins) != 1 or pins[0]['sha256'] != expected_sha256:
        raise OverlayError('bootstrap source pin differs from the signed catalog')
    fd = os.open(source_archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != pins[0]['size']:
            raise OverlayError('expected the signed bootstrap source archive and size')
        # The device cycle may read from the transfer store. Parse the exact bytes hashed.
        raw = stream.read(info.st_size + 1)
    if len(raw) != info.st_size or sha256(raw).hexdigest() != expected_sha256:
        raise OverlayError('bootstrap source archive differs from its independent SHA-256 pin')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        sources = {}
        for name in (*binding_files(expected_sha256), RELEASER):
            if names.count(name) != 1:
                raise OverlayError(f'expected exactly one bootstrap source at {name}')
            entry = archive.getinfo(name)
            if (entry.orig_filename != name or entry.file_size > 1024 * 1024
                    or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)):
                raise OverlayError(f'invalid bootstrap source at {name}')
            sources[name] = archive.read(entry)
    if sha256(sources[RELEASER]).hexdigest() != signed_release_sha256(expected_sha256):
        raise OverlayError('the direct CLI must require a signed distribution IPA')
    return sources


# codesign interprets an unprefixed requirement as a possible filename. Only
# the frozen R2 archive needs argv normalization when binding the certificate.
_R2_ARCHIVE = '05df6d0d898b1afe224c455781b509af5ca601225a1a2d1a66c9086b033fe519'
_R2_BOOTSTRAP = '8d094b9726d837105c979ff7c110887f40d63d5c6c910e8ab4e626e2b06b3938'
_R2_PREIMAGES = {
    IDENTITY_FILES[0]: _R2_BOOTSTRAP,
    IDENTITY_FILES[1]: _R2_BOOTSTRAP,
    IDENTITY_FILES[2]: 'c1827051b8feccbaf132126d734eee7300aca819298747ce4e1db48fef0cff0b',
    IDENTITY_FILES[3]: 'adc9eacc07c0f1098885cbf27e2526a7d87a42d546f5dff54f26a20db61223dc',
    IDENTITY_FILES[4]: '48c450c4dc86c0e8d8978b3233acbf0058a046e153202c8d9142a968cffbb964',
}
_ARGV = {
    '.sh': (b'-R "$requirement" "$launcher"', b'-R "=$requirement" "$launcher"'),
    '.dart': (b"'-R',\n        _signedIosRequirement,", b"'-R',\n        '=$_signedIosRequirement',"),
    '.rb': (b"'-R', requirement, cli,", b"'-R', '=' + requirement, cli,"),
}


R2_TARGET = 'flutter/packages/flutter_tools/lib/src/build_system/targets/ios.dart'
_R2_TARGET_BEFORE = '8f56b80fa642ab4e8f0e55985919768321ab373af91d278022f489de3bb34ef7'
_R2_TARGET_AFTER = '22ee2f49eae877f64b2ab3b9bd59bd049bfff30ae2f7a00bff0c9ecedd958570'

# Only this block of UnpackIOS changes. Pin the complete file on each side so
# the installer and the device audit use the same reviewed Flutter source.
_R2_OLD_BLOCK = b"""    await copyFramework(
      environment,
      environmentType: environmentType,
      framework: Artifact.flutterFramework,
      targetPlatform: TargetPlatform.ios,
      buildMode: buildMode,
    );
    await _copyFrameworkDysm(environment, sdkRoot: sdkRoot, environmentType: environmentType);

    final File frameworkBinary = environment.outputDir
        .childDirectory(FlutterDarwinPlatform.ios.frameworkName)
        .childFile(FlutterDarwinPlatform.ios.binaryName);
    final String frameworkBinaryPath = frameworkBinary.path;
    if (!frameworkBinary.existsSync()) {
      throw Exception('Binary $frameworkBinaryPath does not exist, cannot thin');
    }
    await thinFramework(environment, frameworkBinaryPath, archs);

    await _signFramework(environment, frameworkBinary, buildMode);
  }

"""
_R2_FIXED_BLOCK = b"""    final Directory source = environment.fileSystem.directory(
      environment.artifacts.getArtifactPath(
        Artifact.flutterFramework,
        platform: TargetPlatform.ios,
        mode: buildMode,
        environmentType: environmentType,
      ),
    );
    final Directory framework = environment.outputDir.childDirectory(
      FlutterDarwinPlatform.ios.frameworkName,
    );
    final bool readOnlySource = source.existsSync() && source.statSync().mode & 0x80 == 0;
    if (readOnlySource) {
      await _removePreviousFramework(environment, source, framework);
    }
    await copyFramework(
      environment,
      environmentType: environmentType,
      framework: Artifact.flutterFramework,
      targetPlatform: TargetPlatform.ios,
      buildMode: buildMode,
    );
    // Apple openrsync can ignore --chmod. Only change the fresh copy, before lipo and codesign.
    if (readOnlySource) {
      await _makeWritable(environment, <String>[
        '/bin/chmod',
        '-R',
        '-P',
        'u+w',
        framework.absolute.path,
      ]);
    }
    await _copyFrameworkDysm(environment, sdkRoot: sdkRoot, environmentType: environmentType);

    final File frameworkBinary = framework.childFile(FlutterDarwinPlatform.ios.binaryName);
    final String frameworkBinaryPath = frameworkBinary.path;
    if (!frameworkBinary.existsSync()) {
      throw Exception('Binary $frameworkBinaryPath does not exist, cannot thin');
    }
    await thinFramework(environment, frameworkBinaryPath, archs);

    await _signFramework(environment, frameworkBinary, buildMode);
  }

  Future<void> _removePreviousFramework(
    Environment environment,
    Directory source,
    Directory framework,
  ) async {
    final FileSystem fs = environment.fileSystem;
    final FileSystemEntityType type = fs.typeSync(framework.path, followLinks: false);
    if (type != FileSystemEntityType.notFound && type != FileSystemEntityType.directory) {
      throw Exception('Expected a directory at ${framework.path}');
    }
    final String input = source.resolveSymbolicLinksSync();
    final String output = fs.path.join(
      framework.parent.resolveSymbolicLinksSync(),
      framework.basename,
    );
    if (fs.path.equals(input, output) ||
        fs.path.isWithin(input, output) ||
        fs.path.isWithin(output, input)) {
      throw Exception('Flutter framework output overlaps the SDK framework: $output');
    }

    if (type == FileSystemEntityType.notFound) {
      return;
    }
    // Only directories need write access to unlink old files, which may be hard links.
    await _makeWritable(environment, <String>[
      '/usr/bin/find',
      '-P',
      output,
      '-type',
      'd',
      '-exec',
      '/bin/chmod',
      'u+w',
      '{}',
      '+',
    ]);
    framework.deleteSync(recursive: true);
  }

  Future<void> _makeWritable(Environment environment, List<String> command) async {
    final ProcessResult result = await environment.processManager.run(command);
    if (result.exitCode != 0) {
      throw Exception('Failed to make the copied Flutter.framework writable: ${result.stderr}');
    }
  }

"""


R2_PROVIDER = 'flutter/packages/flutter_tools/lib/src/shorebird/shorebird_apple_provider_admission.dart'
_R2_PROVIDER_BEFORE = 'd074177446b11a89266dd5628ad2fe6ced9c5f6da4048334dd9464e122c7946a'
_R2_PROVIDER_AFTER = '3b56ca1a9e1ca53e555718f5dc9d3e04815d00e357e4fefc860d94e70fe420e4'
_R2_OLD_CLAIMS = b"""    '--entitlements',
    '-',
    '--extract-certificates',
    prefix,
"""
_R2_FIXED_CLAIMS = b"""    '--xml',
    '--entitlements',
    '-',
    '--extract-certificates=$prefix',
"""


_R2_OLD_POLICY = b"""      if (input.manifests.values.any(
        (ShorebirdVerifiedManifest manifest) =>
            !manifest.packageIdentity.apple.contains(slice.team),
      )) {
        _reject('The Apple signing team differs from the verified build manifest');
      }
"""
_R2_FIXED_POLICY = b"""      if (input.manifests.values.any(
        (ShorebirdVerifiedManifest manifest) => ios
            ? manifest.packageIdentity.hasSigners
            : !manifest.packageIdentity.apple.contains(slice.team),
      )) {
        _reject(
          ios
              ? 'The verified iOS build manifest must omit runtime signer pins'
              : 'The Apple signing team differs from the verified build manifest',
        );
      }
"""


def _r2_changes():
    return {
        R2_TARGET: (_R2_TARGET_BEFORE, _R2_TARGET_AFTER, ((_R2_OLD_BLOCK, _R2_FIXED_BLOCK),)),
        R2_PROVIDER: (_R2_PROVIDER_BEFORE, _R2_PROVIDER_AFTER, (
            (_R2_OLD_POLICY, _R2_FIXED_POLICY),
            (_R2_OLD_CLAIMS, _R2_FIXED_CLAIMS),
        )),
    }


def binding_files(source_digest: str) -> tuple[str, ...]:
    return (*IDENTITY_FILES, *_r2_changes()) if source_digest == _R2_ARCHIVE else IDENTITY_FILES


def binding_schema(source_digest: str) -> tuple[int, str]:
    return (3, 'r2-ios-compatibility') if source_digest == _R2_ARCHIVE else (2, 'identity-only')


def _binding(source_archive, expected_sha256, selection, catalog, identity):
    if not isinstance(identity, str) or not re.fullmatch('[0-9A-F]{40}', identity):
        raise OverlayError('expected an uppercase signing certificate fingerprint')
    sources = _sources(source_archive, expected_sha256, catalog)
    files = {}
    replacements = {}
    for name in IDENTITY_FILES:
        original = sources[name]
        if original.count(IDENTITY_TOKEN) != 1:
            raise OverlayError(f'expected exactly one signing identity placeholder at {name}')
        digest = sha256(original).hexdigest()
        legacy, current = _ARGV[Path(name).suffix]
        bound = original
        if expected_sha256 == _R2_ARCHIVE:
            if digest != _R2_PREIMAGES[name] or original.count(legacy) != 1:
                raise OverlayError(f'unrecognized frozen R2 source at {name}')
            bound = original.replace(legacy, current, 1)
        elif name.endswith('.dart') and b"'=$requirement'," in original:
            # The dual-target bootstrap selects the identifier from the verified SDK lock.
            if any(original.count(part) != 1 for part in (
                b'requirement = target._requirement;',
                b'"org.open-shorebird.signed-$name-cli"',
                b'and certificate leaf = H"$_signedAppleIdentity"',
            )):
                raise OverlayError(f'unexpected target-specific codesign requirement at {name}')
            current = b"'-R',\n        '=$requirement',"
        if bound.count(current) != 1 or bound.count(b'-R') != 1 or bound.count(b'/usr/bin/codesign') != 1:
            raise OverlayError(f'unexpected codesign requirement argument at {name}')
        bound = bound.replace(IDENTITY_TOKEN, identity.encode('ascii'))
        replacements[name] = bound
        files[name] = {'old_sha256': digest, 'new_sha256': sha256(bound).hexdigest()}
    if expected_sha256 == _R2_ARCHIVE:
        for name, (before, after, edits) in _r2_changes().items():
            result = sources[name]
            if sha256(result).hexdigest() != before:
                raise OverlayError(f'unrecognized R2 iOS source at {name}')
            for old, fixed in edits:
                if result.count(old) != 1:
                    raise OverlayError(f'expected one approved R2 source block at {name}')
                result = result.replace(old, fixed, 1)
            if sha256(result).hexdigest() != after:
                raise OverlayError(f'unexpected R2 iOS result at {name}')
            replacements[name] = result
            files[name] = {'old_sha256': before, 'new_sha256': after}
    version, kind = binding_schema(expected_sha256)
    return {
        'schema_version': version, 'kind': kind, 'bootstrap_sources_sha256': expected_sha256,
        'cli_revision': selection['cli_revision'], 'flutter_revision': selection['flutter_revision'],
        'files': files,
    }, replacements


def audit(source_archive: Path, expected_sha256: str, selection: dict, catalog: dict, identity: str) -> dict:
    """Derive the source binding from the verified producer and independent pins."""
    record, _ = _binding(source_archive, expected_sha256, selection, catalog, identity)
    return record


def apply(stage: Path, source_archive: Path, expected_sha256: str, selection: dict,
          catalog: dict, identity: str) -> dict:
    record, bound = _binding(source_archive, expected_sha256, selection, catalog, identity)
    expected = {name: row['old_sha256'] for name, row in record['files'].items()}
    expected[RELEASER] = signed_release_sha256(expected_sha256)
    # Keep the checked descriptors open and verify every preimage before the first write.
    with ExitStack() as stack:
        replacements = {}
        for name, digest in expected.items():
            path = stage / name
            for parent in Path(name).parents:
                if not stat.S_ISDIR((stage / parent).lstat().st_mode):
                    raise OverlayError(f'expected a real staging directory at {stage / parent}')
            flags = os.O_RDONLY if name == RELEASER else os.O_RDWR
            fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
            stream = stack.enter_context(os.fdopen(fd, 'rb' if name == RELEASER else 'r+b'))
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OverlayError(f'expected a single regular source at {name}')
            original = stream.read(1024 * 1024 + 1)
            if sha256(original).hexdigest() != digest:
                raise OverlayError(f'staged source differs from the authenticated archive at {name}')
            if name != RELEASER:
                replacements[stream] = bound[name]
        for stream, data in replacements.items():
            stream.seek(0)
            stream.write(data)
            stream.truncate()
    return record

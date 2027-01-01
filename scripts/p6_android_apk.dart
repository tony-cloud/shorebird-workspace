// Run Flutter's release signer and verifier against a local, preloaded toolchain.
import 'dart:convert';
import 'dart:io';

import 'package:args/args.dart';
import 'package:flutter_tools/src/build_info.dart';
import 'package:flutter_tools/src/cache.dart';
import 'package:flutter_tools/src/context_runner.dart';
import 'package:flutter_tools/src/globals.dart' as globals;
import 'package:flutter_tools/src/shorebird/shorebird_native_selection.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_artifact.dart';
import 'package:flutter_tools/src/shorebird/shorebird_verify_artifact_command.dart';
import 'package:flutter_tools/src/shorebird/shorebird_yaml.dart';
import 'package:unified_analytics/unified_analytics.dart';

// Parse the stock command's arguments without triggering SDK cache updates.
class _Verifier extends ShorebirdVerifyArtifactCommand {
  _Verifier(List<String> args) {
    argResults = argParser.parse(args);
  }

  @override
  late final ArgResults argResults;
}

Future<void> main(List<String> args) async {
  final env = Platform.environment;
  Cache.flutterRoot = env['FLUTTER_ROOT']!;
  await runInContext<void>(() async {
    if (args.first == 'shorebird-verify-artifact') {
      await _Verifier(args.sublist(1)).runCommand();
      return;
    }
    if (args.length != 2 || args.first != 'sign') {
      throw const FormatException('Expected sign ASSET_DIR or shorebird-verify-artifact.');
    }
    const target = TargetPlatform.android_arm64;
    final fs = globals.fs;
    final assets = fs.directory(args.last);
    final inputs = ShorebirdNativeSelectionInputs.read(fs, env)
      ..validateTarget(target, const {kAndroidArchs: 'android-arm64'});
    if (inputs.isMeasurement || inputs.assets.length != 1) {
      throw const FormatException('Expected one sealed Android ARM64 baseline.');
    }
    final config = assets.childFile('shorebird.yaml');
    updateShorebirdYaml(
      null,
      config.path,
      environment: env,
      fileSystem: fs,
      targetPlatform: target,
      buildMode: BuildMode.release,
      artifacts: globals.artifacts!,
    );
    final signed = verifyShorebirdBuildManifest(
      config.readAsStringSync(),
      ShorebirdExpectedPolicy.fromEnvironment(env),
      platform: 'android',
      verificationTime: DateTime.now().toUtc(),
    );
    if (signed.appId != inputs.appId ||
        signed.releaseBuildId != inputs.releaseVersion ||
        signed.selectionProtocol != 3 ||
        signed.modules.keys.single != ('android', 'aarch64') ||
        signed.packageIdentity.android.single != env['SHOREBIRD_ANDROID_SIGNING_CERT_SHA256']) {
      throw const FormatException('Signed manifest differs from the requested release.');
    }
    for (final entry in inputs.assets.entries) {
      assets.childFile(entry.key).writeAsStringSync(jsonEncode(entry.value));
    }
  }, overrides: {Analytics: () => const NoOpAnalytics()});
  // Flutter's cached artifact services can keep the command process alive.
  await stdout.flush();
  await stderr.flush();
  exit(0);
}

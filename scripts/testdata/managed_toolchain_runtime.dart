// This fixture runs with the installed package configurations and native VM.
// ignore_for_file: invalid_use_of_visible_for_testing_member

import 'dart:io';

import 'package:args/args.dart';
import 'package:mason_logger/mason_logger.dart';
import 'package:mocktail/mocktail.dart';
import 'package:path/path.dart' as p;
import 'package:scoped_deps/scoped_deps.dart';
import 'package:shorebird_cli/src/abi.dart';
import 'package:shorebird_cli/src/cache.dart';
import 'package:shorebird_cli/src/code_push_client_wrapper.dart';
import 'package:shorebird_cli/src/commands/release/release.dart';
import 'package:shorebird_cli/src/common_arguments.dart';
import 'package:shorebird_cli/src/engine_config.dart';
import 'package:shorebird_cli/src/executables/patch_executable.dart';
import 'package:shorebird_cli/src/logging/logging.dart';
import 'package:shorebird_cli/src/platform.dart';
import 'package:shorebird_cli/src/release_type.dart';
import 'package:shorebird_cli/src/security_profile.dart';
import 'package:shorebird_cli/src/shorebird_cli_command_runner.dart';
import 'package:shorebird_cli/src/shorebird_env.dart';
import 'package:shorebird_cli/src/shorebird_flutter.dart';
import 'package:shorebird_cli/src/shorebird_process.dart';
import 'package:shorebird_cli/src/shorebird_validator.dart';
import 'package:shorebird_code_push_client/shorebird_code_push_client.dart';

class _Args extends Mock implements ArgResults {}

class _Cache extends Mock implements Cache {}

class _Client extends Mock implements CodePushClientWrapper {}

class _Releaser extends Mock implements Releaser {}

class _Validator extends Mock implements ShorebirdValidator {}

class _CacheBoundary implements Exception {}

Future<void> main(List<String> args) async {
  final root = Directory(args[1]);
  const environment = ShorebirdEnv();
  final expected = p.join(root.path, 'flutter', 'bin', 'flutter');
  if (environment.flutterBinaryFile.path != expected) {
    throw StateError('CLI did not select the installed Flutter: $expected');
  }
  final values = {
    abiRef,
    engineConfigRef.overrideWith(() => const EngineConfig.empty()),
    loggerRef.overrideWith(() => ShorebirdLogger(level: Level.verbose)),
    platformRef,
    processRef,
    shorebirdEnvRef.overrideWith(() => environment),
    shorebirdFlutterRef,
    toolchainSecurityRef,
  };
  switch (args[0]) {
    case 'patch':
      await runScoped(
        () => PatchExecutable().run(
          releaseArtifactPath: args[2],
          patchArtifactPath: args[3],
          diffPath: args[4],
        ),
        values: values,
      );
    case 'release':
      await runScoped(() => _verifyRelease(args[2]), values: values);
    default:
      throw ArgumentError('Unknown CLI runtime probe: ${args[0]}');
  }
}

Future<void> _verifyRelease(String outcome) async {
  registerFallbackValue(ReleasePlatform.android);
  final args = _Args();
  final cache = _Cache();
  final api = _Client();
  final releaser = _Releaser();
  final validator = _Validator();

  var cacheCalls = 0;
  var apiCalls = 0;
  var buildCalls = 0;
  when(cache.updateAll).thenAnswer((_) async {
    cacheCalls++;
    throw _CacheBoundary();
  });
  when(() => api.getApp(appId: any(named: 'appId'))).thenAnswer((_) async {
    apiCalls++;
    throw StateError('Release reached the API');
  });
  when(releaser.assertPreconditions).thenAnswer((_) async {});
  when(() => releaser.minimumFlutterVersion).thenReturn(Version(0, 0, 0));
  when(() => releaser.useObfuscation).thenReturn(false);
  when(releaser.assertArgsAreValid).thenAnswer((_) async {});
  when(releaser.buildReleaseArtifacts).thenAnswer((_) async {
    buildCalls++;
    throw StateError('Release reached the build');
  });
  when(() => releaser.releaseType).thenReturn(ReleaseType.android);
  when(
    () => validator.validateFlavors(
      flavorArg: any(named: 'flavorArg'),
      releasePlatform: any(named: 'releasePlatform'),
    ),
  ).thenAnswer((_) async {});
  when(() => args.rest).thenReturn(['android']);
  when(() => args.arguments).thenReturn(['android']);
  when(() => args.wasParsed(any())).thenReturn(false);
  when(() => args[any()]).thenReturn(null);
  when(() => args['dry-run']).thenReturn(false);
  when(() => args['platforms']).thenReturn(['android']);
  when(() => args['flutter-version']).thenReturn('latest');
  when(() => args[CommonArguments.patchSigningArg.name]).thenReturn(true);

  final command = ReleaseCommand(resolveReleaser: (_) => releaser)
    ..testArgResults = args
    ..testRunner = ShorebirdCliCommandRunner();
  try {
    await runScoped(
      command.run,
      values: {
        cacheRef.overrideWith(() => cache),
        codePushClientWrapperRef.overrideWith(() => api),
        shorebirdValidatorRef.overrideWith(() => validator),
      },
    );
    throw StateError('Release returned before the expected preflight boundary');
  } on _CacheBoundary {
    if (outcome != 'valid' ||
        cacheCalls != 1 ||
        apiCalls != 0 ||
        buildCalls != 0) {
      rethrow;
    }
  } on PreconditionFailedExit catch (error) {
    if (outcome != 'tampered' ||
        cacheCalls != 0 ||
        apiCalls != 0 ||
        buildCalls != 0 ||
        !error.failure.message.contains('delegations signature')) {
      rethrow;
    }
    stderr.writeln(error.failure.message);
  }
  stdout.writeln(
    'release $outcome preflight passed; '
    'cache=$cacheCalls api=$apiCalls build=$buildCalls',
  );
}

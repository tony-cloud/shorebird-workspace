import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';

import 'control.dart';
import 'kernel.dart';
import 'launch.dart';
import 'stats.dart';
import 'updater.dart';

const _ca = String.fromEnvironment('BENCH_CA');
const _bridge = MethodChannel('dev.open_shorebird.patch_perf_bench');

const _variant = String.fromEnvironment(
  'BENCH_VARIANT',
  defaultValue: 'unknown',
);

int sink = 0;

final Map<String, Object?> report = {};

String installId() {
  final dir = Directory(documentsPath())..createSync(recursive: true);
  final file = File('${dir.path}/install_id.txt');
  if (!file.existsSync()) {
    final random = Random.secure();
    final id = base64Url.encode(List.generate(18, (_) => random.nextInt(256)));
    file.writeAsStringSync(id, flush: true);
  }
  return file.readAsStringSync();
}

String _env(String key, String fallback) =>
    Platform.environment[key] ?? fallback;

/// Times [body] after warm-up; returns microseconds per rep.
List<double> timeReps(
  int Function() body, {
  int warmup = 3,
  int reps = 15,
  Duration budget = const Duration(seconds: 25),
}) {
  for (var i = 0; i < warmup; i++) {
    sink ^= body();
  }
  final samples = <double>[];
  final total = Stopwatch()..start();
  final sw = Stopwatch();
  for (var i = 0; i < reps; i++) {
    sw.reset();
    sw.start();
    final r = body();
    sw.stop();
    sink ^= r;
    samples.add(sw.elapsedMicroseconds.toDouble());
    if (total.elapsed > budget && samples.length >= 5) break;
  }
  return samples;
}

Map<String, Object?> runMicro(Workset w) {
  final out = <String, Object?>{};
  const plan = <(String, int, int)>[
    ('numeric_loop', 1, 3000000),
    ('virtual_interface_calls', 2, 1000000),
    ('list_map_ops', 3, 300000),
    ('string_building', 4, 100000),
    ('object_allocation', 5, 2000000),
  ];
  for (final (name, mode, n) in plan) {
    final samples = timeReps(() => patchedKernel(mode, n, w));
    final s = Stats(samples).toJson();
    s['ops_per_rep'] = n;
    s['unit'] = 'us_per_rep';
    out[name] = s;
  }
  // AOT-only hot path: calls through a single-implementation base class.
  const chipCalls = 2000000;
  final cs = Stats(timeReps(() {
    var acc = 0;
    final chip = w.chip;
    for (var i = 0; i < chipCalls; i++) {
      acc += chip.weight ^ i;
    }
    return acc;
  })).toJson();
  cs['ops_per_rep'] = chipCalls;
  cs['unit'] = 'us_per_rep';
  out['aot_hotpath_getter'] = cs;
  return out;
}

Map<String, Object?> runTransitions(Workset w) {
  final out = <String, Object?>{};
  const calls = 200000;
  // AOT caller -> (possibly patched) kernel, trivial body.
  final aotToKernel = timeReps(() {
    var acc = 0;
    for (var i = 0; i < calls; i++) {
      acc += patchedKernel(0, i, w);
    }
    return acc;
  }, reps: 15);
  final a = Stats(aotToKernel.map((e) => e * 1000 / calls).toList()).toJson();
  a['calls_per_rep'] = calls;
  a['unit'] = 'ns_per_call';
  out['aot_calls_kernel_tag'] = a;

  // Kernel (interpreted when patched) -> trivial AOT leaf.
  final kernelToAot = timeReps(() => patchedKernel(6, calls, w), reps: 15);
  final b = Stats(kernelToAot.map((e) => e * 1000 / calls).toList()).toJson();
  b['calls_per_rep'] = calls;
  b['unit'] = 'ns_per_call';
  out['kernel_calls_aot_leaf'] = b;

  // Loop-only reference inside the kernel (same loop, no call).
  final loopOnly = timeReps(() => patchedKernel(1, calls, w), reps: 15);
  final c = Stats(loopOnly.map((e) => e * 1000 / calls).toList()).toJson();
  c['calls_per_rep'] = calls;
  c['unit'] = 'ns_per_iteration';
  out['kernel_loop_reference'] = c;
  return out;
}

final Workset workset = Workset();

int itemBuilds = 0;

class Tick extends InheritedWidget {
  const Tick({super.key, required this.frame, required super.child});
  final int frame;
  @override
  bool updateShouldNotify(Tick old) => true;
}

/// A list item whose build() does moderate work in the (patchable) kernel and
/// depends on [Tick], so every visible item rebuilds on every frame.
class Item extends StatelessWidget {
  const Item(this.index, {super.key});
  final int index;

  @override
  Widget build(BuildContext context) {
    context.dependOnInheritedWidgetOfExactType<Tick>();
    itemBuilds++;
    var work = patchedKernel(7, 2000, workset);
    final chip = workset.chip;
    for (var j = 0; j < 1000; j++) {
      work += chip.weight ^ j; // AOT hot path through a single-implementation class
    }
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: Color(0xFF000000 | ((index * 2654435761) & 0xFFFFFF)),
          borderRadius: BorderRadius.circular(8),
        ),
        child: Row(
          children: [
            Padding(
              padding: const EdgeInsets.all(8),
              child: Text(
                'Item $index  w=$work',
                style: const TextStyle(fontSize: 16, color: Color(0xFFFFFFFF)),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class BenchApp extends StatefulWidget {
  const BenchApp({super.key, required this.onReady});
  final void Function(_BenchState) onReady;

  @override
  State<BenchApp> createState() => _BenchState();
}

class _BenchState extends State<BenchApp> with SingleTickerProviderStateMixin {
  final ScrollController controller = ScrollController();
  late final Ticker ticker;
  String status = 'starting';
  bool scrolling = false;
  double offset = 0;
  int ticks = 0;
  Duration? last;

  @override
  void initState() {
    super.initState();
    ticker = createTicker((elapsed) {
      if (!scrolling) return;
      final dt = last == null ? 0 : (elapsed - last!).inMicroseconds / 1e6;
      last = elapsed;
      offset += 3000 * dt;
      if (controller.hasClients) controller.jumpTo(offset);
      // Rebuild all visible items every frame (they depend on Tick).
      ticks++;
      setState(() {});
    });
    ticker.start();
    WidgetsBinding.instance.addPostFrameCallback((_) => widget.onReady(this));
  }

  void setStatus(String s) {
    try {
      final dir = Directory(documentsPath())..createSync(recursive: true);
      File('${dir.path}/progress.txt').writeAsStringSync(
        '${DateTime.now().toIso8601String()} $_variant $s\n',
        mode: FileMode.append,
      );
    } catch (_) {}
    setState(() => status = s);
  }

  @override
  void dispose() {
    ticker.dispose();
    controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Directionality(
      textDirection: TextDirection.ltr,
      child: Tick(
        frame: ticks,
        child: ColoredBox(
          color: const Color(0xFFFFFFFF),
          child: Column(
            children: [
              const SizedBox(height: 48),
              Text(
                'bench $_variant: $status',
                style: const TextStyle(fontSize: 18, color: Color(0xFF000000)),
              ),
              Expanded(
                child: ListView.builder(
                  controller: controller,
                  itemExtent: 56,
                  itemBuilder: (context, i) => Item(i),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

Map<String, Object?> frameStats(List<FrameTiming> t) {
  final build = t.map((e) => e.buildDuration.inMicroseconds / 1000).toList();
  final raster = t.map((e) => e.rasterDuration.inMicroseconds / 1000).toList();
  final total = t.map((e) => e.totalSpan.inMicroseconds / 1000).toList();
  final over16 = total.where((e) => e > 16.7).length;
  final over8 = total.where((e) => e > 8.4).length;
  return {
    'frames': t.length,
    'build_ms': Stats(build).toJson(),
    'raster_ms': Stats(raster).toJson(),
    'total_span_ms': Stats(total).toJson(),
    'frames_over_16_7ms': over16,
    'frames_over_8_4ms': over8,
    'unit': 'ms',
  };
}

Future<Map<String, Object?>> sampleFrames(_BenchState app) async {
  final binding = WidgetsBinding.instance;
  final wait = Stopwatch()..start();
  while (binding.lifecycleState != AppLifecycleState.resumed) {
    if (wait.elapsed >= const Duration(seconds: 15)) {
      throw StateError('Waiting for active app timed out. Dismiss dialogs.');
    }
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }

  var interrupted = false;
  final listener = AppLifecycleListener(
    onStateChange: (state) {
      if (state != AppLifecycleState.resumed) interrupted = true;
    },
  );
  final timings = <int, FrameTiming>{};
  void collect(List<FrameTiming> batch) {
    for (final timing in batch) {
      timings[timing.frameNumber] = timing;
    }
  }

  const gapLimit = Duration(milliseconds: 500);
  var maxGap = Duration.zero;
  Future<void> nextScrollFrame() async {
    final before = app.ticks;
    final builds = itemBuilds;
    final offset = app.offset;
    final gap = Stopwatch()..start();
    await binding.endOfFrame.timeout(gapLimit);
    final elapsed = gap.elapsed;
    if (interrupted ||
        elapsed > gapLimit ||
        app.ticks != before + 1 ||
        itemBuilds <= builds ||
        !app.controller.hasClients ||
        (before > 0 && app.offset <= offset)) {
      throw StateError('Scrolling interrupted. Keep the app visible.');
    }
    if (elapsed > maxGap) maxGap = elapsed;
  }

  binding.addTimingsCallback(collect);
  try {
    app.scrolling = true;
    final warmup = Stopwatch()..start();
    while (warmup.elapsed < const Duration(seconds: 3)) {
      await nextScrollFrame();
    }
    maxGap = Duration.zero;
    final buildsBefore = itemBuilds;
    final frames = <int>{};
    final window = Stopwatch()..start();
    while (window.elapsed < const Duration(seconds: 10)) {
      await nextScrollFrame();
      final number = binding.platformDispatcher.frameData.frameNumber;
      if (number < 0 || !frames.add(number)) {
        throw StateError('Invalid engine frame number $number');
      }
    }
    window.stop();
    app.scrolling = false;
    final builds = itemBuilds - buildsBefore;

    // Release engines batch timings. Match by frame number, even when a
    // delivery contains both warm-up and measured frames.
    final drain = Stopwatch()..start();
    while (!timings.containsKey(frames.last) &&
        drain.elapsed < const Duration(seconds: 3)) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    final measured = frames
        .map((id) => timings[id])
        .whereType<FrameTiming>()
        .toList();
    if (interrupted ||
        window.elapsedMilliseconds > 10500 ||
        frames.length < 100 ||
        !timings.containsKey(frames.last) ||
        measured.length < frames.length * 0.95) {
      throw StateError(
        'Incomplete frame sample: ${measured.length}/${frames.length} timings, '
        'interrupted=$interrupted. Keep the app visible.',
      );
    }
    return {
      ...frameStats(measured),
      'item_builds': builds,
      'ticks': frames.length,
      'elapsed_ms': window.elapsedMilliseconds,
      'max_tick_gap_ms': maxGap.inMicroseconds / 1000,
      'resumed': true,
    };
  } finally {
    app.scrolling = false;
    binding.removeTimingsCallback(collect);
    listener.dispose();
  }
}

void _startReceipt(String run, String variantLabel) {
  report['variant'] = variantLabel;
  report['run'] = run;
  report['kernel_tag'] = patchedKernel(0, 0, workset);
  report['chip_weight'] = workset.chip.weight;
  report['install_id'] = installId();
  report['started'] = DateTime.now().toUtc().toIso8601String();
  report['dart_version'] = Platform.version;
  report['dpr'] = ui.PlatformDispatcher.instance.views.first.devicePixelRatio;
  report['refresh_hz'] =
      ui.PlatformDispatcher.instance.views.first.display.refreshRate;
}

Future<void> _measure(_BenchState app) async {
  app.setStatus('micro');
  await Future<void>.delayed(const Duration(milliseconds: 300));
  report['micro'] = runMicro(workset);
  app.setStatus('transitions');
  await Future<void>.delayed(const Duration(milliseconds: 100));
  report['transitions'] = runTransitions(workset);
  app.setStatus('frames');
  await Future<void>.delayed(const Duration(milliseconds: 500));
  report['frames'] = await sampleFrames(app);
  report['sink'] = sink;
  report['finished'] = DateTime.now().toUtc().toIso8601String();
}

Future<void> runAll(_BenchState app) async {
  final run = consumeLaunchId(
    Directory(documentsPath()),
    Platform.environment['BENCH_RUN'],
  );
  _startReceipt(run, _env('BENCH_VARIANT', _variant));
  await _measure(app);
  writeResult(app);
}

Future<void> _runControlled(_BenchState app) async {
  final launch = await _bridge.invokeMapMethod<String, String>('launch');
  final controller = BenchControl(launch!['url']!, launch['token']!, _ca);
  try {
    app.setStatus('Connecting to controller');
    final BenchAction request;
    try {
      request = await controller.action();
    } on TimeoutException {
      app.setStatus(
        'Controller timed out. Allow local network access and relaunch.',
      );
      return;
    }
    report['action'] = request.action;
    app.setStatus(request.action);
    try {
      _startReceipt(request.run, _variant);
      report['running'] = runningPatch();
      report['activation'] = await _bridge.invokeMapMethod<String, Object?>(
        'activation',
      );
      switch (request.action) {
        case 'check':
          report['update_status'] = await Isolate.run(performUpdate);
        case 'enroll':
          report['enrolled'] = await enroll(controller, request.provision!);
        case 'sample':
          await _measure(app);
        case 'probe':
          break;
      }
      report['next'] = nextPatch();
      report['selection'] = selectionStatus();
      report['client_id_hash'] = await _bridge.invokeMethod<String>(
        'clientIdHash',
        installationId(),
      );
      report['finished'] ??= DateTime.now().toUtc().toIso8601String();
    } catch (error) {
      // HTTP and enrollment errors may contain account or transport details.
      report['error'] = request.action == 'sample' && error is StateError
          ? error.message
          : '${request.action} failed (${error.runtimeType})';
    }
    await controller.finish(request, report);
    app.setStatus(report['error'] as String? ?? 'DONE ${request.label}');
  } finally {
    controller.close();
  }
}

void writeResult(_BenchState app) {
  final variantLabel = report['variant'];
  final run = report['run'];
  final dir = Directory(documentsPath());
  dir.createSync(recursive: true);
  final file = File('${dir.path}/bench_${variantLabel}_$run.json');
  final tmp = File('${file.path}.tmp');
  tmp.writeAsStringSync(const JsonEncoder.withIndent(' ').convert(report));
  tmp.renameSync(file.path);
  if (report.containsKey('error')) return;
  app.setStatus('DONE ${file.uri.pathSegments.last}');
  // ignore: avoid_print
  print('BENCH_DONE ${file.path}');
}

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(
    BenchApp(
      onReady: (s) {
        if (_ca.isNotEmpty) {
          unawaited(
            _runControlled(s).catchError((Object error) {
              s.setStatus('Controller failure (${error.runtimeType})');
            }),
          );
          return;
        }
        unawaited(
          runAll(s).catchError((Object e, StackTrace st) {
            // ignore: avoid_print
            print('BENCH_ERROR $e\n$st');
            s.setStatus('ERROR $e');
            report['error'] = e.toString();
            writeResult(s);
          }),
        );
      },
    ),
  );
}

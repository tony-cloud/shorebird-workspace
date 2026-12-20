import 'dart:async';
import 'dart:convert';
import 'dart:ffi' hide Size;
import 'dart:ffi' as ffi show Size;
import 'dart:io';
import 'dart:isolate';

import 'package:drift/drift.dart';
import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../manufacturing/swd/libusb_host_io.dart';
import '../services/automation/automation_database.dart';
import 'account_config.dart';

part 'p4_updater_abi.dart';

const _bridge = MethodChannel('dev.open_shorebird.p4_dalimaster');
const _content = String.fromEnvironment('P4_CONTENT', defaultValue: 'base');

class P4Observation extends StatefulWidget {
  const P4Observation({required this.app, super.key});

  final Widget app;

  @override
  State<P4Observation> createState() => _P4ObservationState();
}

class _P4ObservationState extends State<P4Observation> {
  final _marker = GlobalKey();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(_observe()));
  }

  Future<bool> _regex(String input, int expected) async {
    final db = AutomationDatabase(NativeDatabase.memory());
    try {
      final row = await db
          .customSelect(
            'SELECT ? REGEXP ? AS matched',
            variables: [
              Variable.withString(input),
              Variable.withString(r'^DALI-[0-9]{2}$'),
            ],
          )
          .getSingle();
      return row.read<int>('matched') == expected;
    } finally {
      await db.close();
    }
  }

  Future<void> _observe() async {
    var nonce = '';
    try {
      final launch = await _bridge.invokeMapMethod<String, String>('launch');
      nonce = launch?['nonce'] ?? '';
      if (!RegExp(r'^[a-f0-9]{32}$').hasMatch(nonce)) return;
      final action = launch?['action'];
      if (action == 'cleanup') {
        final provider = await _bridge.invokeMapMethod<String, Object?>(
          'keyInfo',
        );
        final cleanup = {
          'nonce': nonce,
          'cleanup': provider?['removed'] == true,
          'marker_present': provider?['marker_present'] == true,
        };
        debugPrint('P4_DALIMASTER ${jsonEncode(cleanup)}');
        return;
      }

      final prefs = SharedPreferencesAsync();
      const dataKey = 'p4_shorebird_fixture_data';
      var data = await prefs.getString(dataKey);
      if (data == null) {
        await prefs.setString(dataKey, nonce);
        data = await prefs.getString(dataKey);
      }
      final running = _runningPatch();
      final result = switch (action) {
        'probe' => null,
        'update' || 'refused-update' => await Isolate.run(_performUpdate),
        'enroll' => await _enroll(),
        _ => throw const FormatException(),
      };
      final provider = action == 'refused-update'
          ? null
          : await _bridge.invokeMapMethod<String, Object?>('keyInfo');
      final regexPositive = await _regex('DALI-42', 1);
      final regexNegative = await _regex('DALI-x', 0);
      final usbCount = await p4CountBundledUsbDevices();
      final marker = _marker.currentContext?.findRenderObject();
      final rendered =
          marker is RenderParagraph &&
          marker.attached &&
          marker.hasSize &&
          marker.size.width > 0 &&
          marker.size.height > 0 &&
          await _bridge.invokeMethod<bool>('windowVisible') == true;
      final observation = {
        'nonce': nonce,
        'content': _content,
        'running': running,
        'next': _nextPatch(),
        'selection': _selectionStatus(),
        'result': result,
        'provider': provider,
        'data_marker': data,
        'rendered': rendered,
        'ffi': {
          'regex_positive': regexPositive,
          'regex_negative': regexNegative,
          'libusb_loaded': true,
          'libusb_enumerated': true,
          'libusb_device_count': usbCount,
        },
      };
      debugPrint('P4_DALIMASTER ${jsonEncode(observation)}');
    } catch (_) {
      debugPrint(
        'P4_DALIMASTER ${jsonEncode({'nonce': nonce, 'failed': true})}',
      );
    }
  }

  @override
  Widget build(BuildContext context) => Directionality(
    textDirection: TextDirection.ltr,
    child: Stack(
      fit: StackFit.expand,
      children: [
        widget.app,
        Positioned(
          top: 8,
          right: 8,
          child: IgnorePointer(
            child: ColoredBox(
              color: const Color(0xff14233a),
              child: Padding(
                padding: const EdgeInsets.all(8),
                child: Text(
                  'Shorebird P4  ${_content.toUpperCase()}',
                  key: _marker,
                  style: const TextStyle(
                    color: Color(0xffffffff),
                    fontSize: 14,
                  ),
                ),
              ),
            ),
          ),
        ),
      ],
    ),
  );
}

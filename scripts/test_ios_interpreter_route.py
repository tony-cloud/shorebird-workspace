#!/usr/bin/env python3
"""Controls for the generated iOS release interpreter build graph."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from ios_interpreter_route import verify_ios_route


ARGS = """\
target_os = "ios"
target_cpu = "arm64"
dart_target_arch = "arm64"
flutter_runtime_mode = "release"
dart_runtime_mode = "release"
use_simulator = false
use_ios_simulator = false
ios_use_simulator = false
dart_dynamic_modules = false
dart_enable_aot_patching = true
dart_enable_shorebird_interpreter = true
flutter_prebuilt_dart_sdk = false
dart_mixed_mode = true
shorebird_mixed_mode = true
shorebird_mixed_dev_patch = false
"""
SHELL = "obj/flutter/shell/common/shorebird/shorebird.ninja"
VM = "obj/flutter/third_party/dart/runtime/vm/libdart_vm_aotruntime.ninja"
APP = "obj/flutter/shell/platform/darwin/ios/flutter_framework_source.ninja"
RUNTIME = "obj/flutter/runtime/runtime.ninja"
PATCH = "obj/flutter/runtime/shorebird/interpreter_patch.ninja"
LINK = "obj/flutter/shell/platform/darwin/ios/create_flutter_framework_dylib.ninja"
EDGES = {
    SHELL: (
        ("obj/flutter/shell/common/shorebird/shorebird.shorebird.o",
         "cxx ../../flutter/shell/common/shorebird/shorebird.cc"),
    ),
    VM: (
        ("obj/flutter/third_party/dart/runtime/vm/libdart_vm_aotruntime.interpreter.o",
         "cxx ../../flutter/third_party/dart/runtime/vm/interpreter.cc"),
        ("obj/flutter/third_party/dart/runtime/vm/libdart_vm_aotruntime.bytecode_reader.o",
         "cxx ../../flutter/third_party/dart/runtime/vm/bytecode_reader.cc"),
        ("obj/flutter/third_party/dart/runtime/vm/libdart_vm_aotruntime.mixed_mode.o",
         "cxx ../../flutter/third_party/dart/runtime/vm/mixed_mode.cc"),
    ),
    APP: (
        ("obj/flutter/shell/platform/darwin/ios/framework/Source/flutter_framework_source.FlutterDartProject.o",
         "objcxx ../../flutter/shell/platform/darwin/ios/framework/Source/FlutterDartProject.mm"),
    ),
    PATCH: (
        ("obj/flutter/runtime/shorebird/interpreter_patch.interpreter_patch.o",
         "cxx ../../flutter/runtime/shorebird/interpreter_patch.cc"),
        ("obj/flutter/runtime/shorebird/interpreter_patch.interpreter_patch_dart.o",
         "cxx ../../flutter/runtime/shorebird/interpreter_patch_dart.cc"),
    ),
    RUNTIME: (
        ("obj/flutter/runtime/runtime.dart_snapshot.o", "cxx ../../flutter/runtime/dart_snapshot.cc"),
        ("obj/flutter/runtime/shorebird/runtime.mixed_patch.o", "cxx ../../flutter/runtime/shorebird/mixed_patch.cc"),
    ),
}
OBJECTS = tuple(obj for edges in EDGES.values() for obj, _ in edges)


def write_graph(output: Path) -> None:
    """Write only the generated Ninja fixtures so callers can supply their own GN arguments."""
    shell = "defines = -DNDEBUG -DSHOREBIRD_USE_INTERPRETER=1 -DSHOREBIRD_MIXED_MODE=1\n"
    vm = """\
defines = -DPRODUCT -DDART_PRECOMPILED_RUNTIME -DDART_INCLUDE_SIMULATOR $
    -DDART_MIXED_MODE -DDART_BYTECODE_INTERPRETER=1 -DDART_SHOREBIRD_INTERPRETER -DDART_ENABLE_AOT_PATCHING
"""
    files = {}
    for name, edges in EDGES.items():
        text = vm if name == VM else shell
        binding = "cflags_objcc" if name == APP else "cflags_cc"
        text += f"cflags = -arch arm64\n{binding} = -std=c++20\n"
        for obj, command in edges:
            deps = "" if name == VM else " || phony/target.inputdeps"
            text += f"build {obj}: {command}{deps}\n"
            text += f"  source_file_part = {Path(command).name}\n"
        files[name] = text
    link = "build ./libFlutter.dylib ./libFlutter.dylib.TOC: solink "
    link += " $\n    ".join(OBJECTS) + " | obj/other.a || phony/framework.inputdeps\n"
    link += "  ldflags = -arch arm64\n"
    files[LINK] = link
    for name, text in files.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class IosInterpreterRouteTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name)
        self.args = self.output / "args.gn"
        self.args.write_text(ARGS, encoding="utf-8")
        write_graph(self.output)

    def reject(self, name, old, new, message):
        path = self.output / name
        original = path.read_text(encoding="utf-8")
        self.assertIn(old, original)
        path.write_text(original.replace(old, new, 1), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, message):
            verify_ios_route(self.output)
        path.write_text(original, encoding="utf-8")

    def test_device_graph_allows_vm_simulator_support_and_obsolete_args(self):
        verify_ios_route(self.output)
        self.args.write_text(
            'target_os = "android"\n' + ARGS +
            'shorebird_use_interpreter = false\nshorebird_enable_aot_patching = true\n'
            '# shorebird_mixed_mode = false\n',
            encoding="utf-8",
        )
        verify_ios_route(self.output)

    def test_required_args_and_unsafe_final_assignments(self):
        for line in ARGS.splitlines():
            key, value = line.split(" = ")
            unsafe = {"false": "true", "true": "false"}.get(value, '"other"')
            with self.subTest(key=key):
                self.reject("args.gn", line, f"{line}\n{key} = {unsafe}", key)
                if key not in ("use_simulator", "use_ios_simulator", "ios_use_simulator"):
                    self.reject("args.gn", line, f"# {line}", key)

    def test_defines_must_be_exact_and_in_target_defines(self):
        shell = ("-DSHOREBIRD_USE_INTERPRETER=1", "-DSHOREBIRD_MIXED_MODE=1")
        vm = ("-DPRODUCT", "-DDART_PRECOMPILED_RUNTIME", "-DDART_MIXED_MODE",
              "-DDART_BYTECODE_INTERPRETER=1", "-DDART_SHOREBIRD_INTERPRETER",
              "-DDART_ENABLE_AOT_PATCHING")
        for name in EDGES:
            flags = vm if name == VM else shell
            for flag in flags:
                with self.subTest(name=name, flag=flag):
                    self.reject(name, flag, flag + "_OTHER", flag)
                    self.reject(name, flag, f"\n# {flag}\nother = {flag}", flag)
                    self.reject(name, flag, f"{flag} -U{flag[2:].split('=')[0]}", flag)

    def test_conflicts_and_local_overrides(self):
        self.reject(SHELL, " -DNDEBUG", " -DSHOREBIRD_MIXED_MODE=0", "SHOREBIRD_MIXED_MODE")
        self.reject(VM, " -std=c++20", " -U DART_MIXED_MODE", "DART_MIXED_MODE")
        self.reject(VM, "  source_file_part", "  defines = -DPRODUCT\n  source_file_part", "override")
        self.reject(SHELL, "cflags =", "defines = -DNDEBUG\ncflags =", "override")
        self.reject(VM, "  source_file_part", "  cflags = -DPRODUCT=0\n  source_file_part", "PRODUCT")
        self.reject(RUNTIME, "cflags_cc =", "cflags_cc = -USHOREBIRD_MIXED_MODE", "SHOREBIRD_MIXED_MODE")
        self.reject(PATCH, "cflags =", "cflags = -DSHOREBIRD_USE_INTERPRETER=0", "SHOREBIRD_USE_INTERPRETER")

    def test_flutter_dart_project_rejects_development_hook(self):
        macro = "SHOREBIRD_MIXED_DEV_PATCH"
        for flag in (f"-D{macro}=1", f"-D {macro}=0", f"-Wp,-D{macro}", f"-Xclang -D -Xclang {macro}"):
            with self.subTest(flag=flag):
                self.reject(APP, "cflags_objcc =", f"cflags_objcc = {flag}", macro)
        self.reject(APP, "  source_file_part", f"  cflags_objcc = -D{macro}\n  source_file_part", macro)
        self.reject(APP, "cflags_objcc =", f"dev = -D{macro}\ncflags_objcc = $dev", "unresolved")

    def test_forbidden_macros_even_when_defined_to_zero(self):
        for name in EDGES:
            for macro in ("DART_DYNAMIC_MODULES", "SHOREBIRD_MIXED_DEV_PATCH"):
                for value in ("", "=0", "=1"):
                    with self.subTest(name=name, macro=macro, value=value):
                        self.reject(name, "defines =", f"defines = -D{macro}{value}", macro)

    def test_compile_edges_in_the_correct_target(self):
        for name, edges in EDGES.items():
            for obj, command in edges:
                with self.subTest(obj=obj):
                    rule, source = command.split()
                    self.reject(name, f"build {obj}", f"# build {obj}", "missing compile")
                    self.reject(name, command, f"phony {source}", rule)
                    self.reject(name, command, f"{rule} ../../other/{Path(source).name}", rule)

    def test_link_requires_every_exact_explicit_object(self):
        for obj in OBJECTS:
            with self.subTest(obj=obj):
                self.reject(LINK, obj, f"obj/other/{Path(obj).name}", "missing explicit")
                self.reject(LINK, obj, f"{obj}.bak", "missing explicit")
        for separator in ("|", "||", "#"):
            self.reject(LINK, OBJECTS[-1], f"{separator} {OBJECTS[-1]}", "runtime.mixed_patch")

    def test_only_one_framework_solink_counts(self):
        self.reject(LINK, "solink ", "phony ", "solink")
        self.reject(LINK, "build ./libFlutter.dylib ", "build ./decoy.dylib ", "solink")
        self.reject(LINK, "build ", "# build ", "solink")
        self.reject(LINK, "build ", "build ./libFlutter.dylib: solink decoy.o\nbuild ", "solink")
        self.reject(LINK, OBJECTS[-1], f"decoy.o\nbuild ./other: solink {OBJECTS[-1]}", "missing explicit")

    def test_missing_or_unreadable_files(self):
        for name in ("args.gn", *EDGES, LINK):
            with self.subTest(name=name):
                path = self.output / name
                original = path.read_bytes()
                path.unlink()
                with self.assertRaisesRegex(ValueError, Path(name).name):
                    verify_ios_route(self.output)
                path.write_bytes(b"\xff")
                with self.assertRaisesRegex(ValueError, Path(name).name):
                    verify_ios_route(self.output)
                path.write_bytes(original)

    def test_cli(self):
        command = [sys.executable, str(Path(__file__).with_name("ios_interpreter_route.py")), str(self.output)]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.output / LINK).unlink()
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(Path(LINK).name, result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()

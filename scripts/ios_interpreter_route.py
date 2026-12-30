#!/usr/bin/env python3
"""Verify the generated iOS release interpreter compile and framework link inputs."""

import argparse
from pathlib import Path, PurePosixPath
import re
import shlex


_GN_ARGS = {
    "target_os": '"ios"',
    "target_cpu": '"arm64"',
    "dart_target_arch": '"arm64"',
    "flutter_runtime_mode": '"release"',
    "dart_runtime_mode": '"release"',
    "dart_dynamic_modules": "false",
    "dart_enable_aot_patching": "true",
    "dart_enable_shorebird_interpreter": "true",
    "flutter_prebuilt_dart_sdk": "false",
    "dart_mixed_mode": "true",
    "shorebird_mixed_mode": "true",
    "shorebird_mixed_dev_patch": "false",
}
_FRAMEWORK = "obj/flutter/shell/platform/darwin/ios/create_flutter_framework_dylib.ninja"
_SHOREBIRD_DEFINES = {"-DSHOREBIRD_USE_INTERPRETER=1", "-DSHOREBIRD_MIXED_MODE=1"}
_VM_DEFINES = {
    "-DPRODUCT", "-DDART_PRECOMPILED_RUNTIME", "-DDART_MIXED_MODE",
    "-DDART_BYTECODE_INTERPRETER=1", "-DDART_SHOREBIRD_INTERPRETER",
    "-DDART_ENABLE_AOT_PATCHING",
}
_FORBIDDEN = {"DART_DYNAMIC_MODULES", "SHOREBIRD_MIXED_DEV_PATCH"}
_TARGETS = (
    ("obj/flutter/shell/common/shorebird/shorebird", ("shorebird.cc",), _SHOREBIRD_DEFINES),
    ("obj/flutter/shell/platform/darwin/ios/flutter_framework_source",
     ("framework/Source/FlutterDartProject.mm",), _SHOREBIRD_DEFINES),
    ("obj/flutter/runtime/runtime", ("dart_snapshot.cc", "shorebird/mixed_patch.cc"), _SHOREBIRD_DEFINES),
    ("obj/flutter/runtime/shorebird/interpreter_patch",
     ("interpreter_patch.cc", "interpreter_patch_dart.cc"), _SHOREBIRD_DEFINES),
    ("obj/flutter/third_party/dart/runtime/vm/libdart_vm_aotruntime",
     ("interpreter.cc", "bytecode_reader.cc", "mixed_mode.cc"), _VM_DEFINES),
)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ValueError(f"Cannot read {path}: {error}") from error


def _verify_args(path: Path) -> None:
    # GN uses the final assignment when several arguments set the same key.
    args = {}
    for line in _read(path).splitlines():
        key, separator, value = line.partition("#")[0].partition("=")
        if separator:
            args[key.strip()] = value.strip()
    for key, expected in _GN_ARGS.items():
        if args.get(key) != expected:
            raise ValueError(f"{path}: expected {key} = {expected}, found {args.get(key, 'missing')}")
    for key in ("use_simulator", "use_ios_simulator", "ios_use_simulator"):
        if args.get(key, "false") != "false":
            raise ValueError(f"{path}: iOS device builds require {key} = false")


def _ninja_lines(path: Path):
    """Join Ninja continuations while preserving build-local indentation."""
    pending = ""
    for raw in _read(path).splitlines():
        line = pending + raw.lstrip() if pending else raw
        line = line.partition("#")[0]
        if (len(line) - len(line.rstrip("$"))) % 2:
            pending = line[:-1]
            continue
        pending = ""
        if line.strip():
            yield line.rstrip()
    if pending:
        raise ValueError(f"{path}: unfinished Ninja continuation")


def _edge(line: str):
    # An escaped space belongs to the path. Only explicit outputs and inputs
    # identify the compiled source or an object supplied to the linker.
    outputs, _, inputs = line.replace("$ ", "\0").partition(":")
    command = inputs.partition("|")[0].split()
    return outputs.partition("|")[0].split()[1:], command


def _check_flags(path: Path, binding: str, value: str, required: set) -> None:
    # GN emits literal flags here. A Ninja variable could override a route macro.
    if re.search(r"\$[\w{]", value.replace("$$", "")):
        raise ValueError(f"{path}: unresolved Ninja variable in {binding}")
    try:
        words = shlex.split(value.replace("$ ", " "))
    except ValueError as error:
        raise ValueError(f"{path}: invalid {binding}: {error}") from error
    flags = []
    for word in words:
        if word.startswith("-Wp,"):
            flags.extend(word[4:].split(","))
        elif word not in ("-Xclang", "-Xpreprocessor"):
            flags.append(word)
    expected = {flag[2:].partition("=")[0]: flag for flag in required}
    for index, flag in enumerate(flags):
        if not flag.startswith(("-D", "-U")):
            continue
        argument = flag[2:] or (flags[index + 1] if index + 1 < len(flags) else "")
        name = re.match(r"\w+", argument)
        if not name:
            continue
        macro = name.group()
        if macro in _FORBIDDEN and flag.startswith("-D"):
            raise ValueError(f"{path}: forbidden {macro} in {binding}")
        if macro in expected and flag != expected[macro]:
            raise ValueError(f"{path}: {binding} overrides {expected[macro]} with {flag}")
    if binding == "defines":
        missing = required.difference(words)
        if missing:
            raise ValueError(f"{path}: missing compiler defines {', '.join(sorted(missing))}")


def _verify_target(output: Path, target: str, sources: tuple, required: set) -> set:
    path = output / (target + ".ninja")
    label = PurePosixPath(target)
    objects = {}
    for source in sources:
        # GN preserves the source's subdirectory in the object path.
        unit = label.parent / source
        obj = unit.with_name(f"{label.name}.{unit.stem}.o")
        rule = "objcxx" if unit.suffix == ".mm" else "cxx"
        objects[str(obj)] = [rule, f"../../{unit.relative_to('obj')}"]
    seen = set()
    defines_seen = False
    for line in _ninja_lines(path):
        binding = re.fullmatch(r"(\s*)(defines|cflags|cflags_cc|cflags_objcc|include_dirs)\s*=\s*(.*)", line)
        if binding:
            indent, key, value = binding.groups()
            if key == "defines":
                if indent or defines_seen:
                    raise ValueError(f"{path}: unexpected override of target defines")
                defines_seen = True
            _check_flags(path, key, value, required)
        elif line.startswith("build "):
            outputs, command = _edge(line)
            for obj in objects.keys() & set(outputs):
                if not defines_seen:
                    raise ValueError(f"{path}: missing target defines before {obj}")
                if obj in seen or outputs != [obj] or command != objects[obj]:
                    rule, source = objects[obj]
                    raise ValueError(f"{path}: expected one {rule} edge for {obj} from {source}")
                seen.add(obj)
    missing = objects.keys() - seen
    if missing:
        raise ValueError(f"{path}: missing compile edges for {', '.join(sorted(missing))}")
    return seen


def verify_ios_route(output: Path) -> None:
    """Check the device build graph produced by GN before consuming its engine."""
    _verify_args(output / "args.gn")
    objects = set()
    for target, sources, required in _TARGETS:
        objects.update(_verify_target(output, target, sources, required))
    path = output / _FRAMEWORK
    edges = []
    for line in _ninja_lines(path):
        if line.startswith("build "):
            outputs, command = _edge(line)
            if "./libFlutter.dylib" in outputs:
                edges.append(command)
    if len(edges) != 1 or edges[0][:1] != ["solink"]:
        raise ValueError(f"{path}: expected exactly one ./libFlutter.dylib solink edge")
    missing = objects.difference(edges[0][1:])
    if missing:
        raise ValueError(f"{path}: missing explicit ./libFlutter.dylib inputs {', '.join(sorted(missing))}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="GN output directory for the iOS engine")
    args = parser.parse_args()
    try:
        verify_ios_route(args.output)
    except ValueError as error:
        parser.exit(1, f"error: {error}\n")


if __name__ == "__main__":
    main()

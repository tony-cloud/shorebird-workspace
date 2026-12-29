#!/usr/bin/env python3
"""Tests for inventory_release_binaries.py using synthetic ELF/Mach-O/PE files."""

from __future__ import annotations

import io
import json
from pathlib import Path
import stat
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inventory_release_binaries as inv  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ENGINE = '44a553c3b3c7797c7f0f20961d46a8b17e06444c'


def strtab(names: list[str]) -> tuple[bytes, list[int]]:
    data = b'\0'
    offsets = []
    for name in names:
        offsets.append(len(data))
        data += name.encode() + b'\0'
    return data, offsets


def build_elf(exports: list[str], *, hidden: list[str] = (), undefined: list[str] = (),
              elf64: bool = True, machine: int = 183, android: bool = False, debug: bool = False,
              extra_sections: tuple[str, ...] = ()) -> bytes:
    """Minimal little-endian ELF with .dynsym/.dynstr/.shstrtab sections."""
    names = list(exports) + list(hidden) + list(undefined)
    dynstr, offsets = strtab(names)
    sym_size = 24 if elf64 else 16
    symbols = [b'\0' * sym_size]
    for index, offset in enumerate(offsets):
        name = names[index]
        shndx = 0 if name in undefined else 7
        other = 2 if name in hidden else 0  # STV_HIDDEN
        info = (1 << 4) | 2  # GLOBAL FUNC
        if elf64:
            symbols.append(struct.pack('<IBBHQQ', offset, info, other, shndx, 0x1000, 4))
        else:
            symbols.append(struct.pack('<IIIBBH', offset, 0x1000, 4, info, other, shndx))
    dynsym = b''.join(symbols)
    extra = (['.note.android.ident'] if android else []) + (['.debug_info'] if debug else [])
    extra.extend(extra_sections)
    section_names = ['', '.dynsym', '.dynstr', '.shstrtab'] + extra
    shstrtab, name_offsets = strtab(section_names[1:])
    name_offsets = [0] + name_offsets
    header_size = 64 if elf64 else 52
    payloads = [b'', dynsym, dynstr, shstrtab] + [b'\0' * 8 for _ in extra]
    offsets = []
    cursor = header_size
    body = b''
    for payload in payloads:
        offsets.append(cursor if payload else 0)
        body += payload
        cursor += len(payload)
    shoff = cursor
    kinds = [0, 11, 3, 3] + [7 if name.startswith('.note') else 1 for name in extra]
    links = [0, 2, 0, 0] + [0 for _ in extra]
    entsizes = [0, sym_size, 0, 0] + [0 for _ in extra]
    sections = b''
    for index, payload in enumerate(payloads):
        fields = (name_offsets[index], kinds[index], 0, 0, offsets[index], len(payload),
                  links[index], 0, 0, entsizes[index])
        sections += struct.pack('<IIQQQQIIQQ' if elf64 else '<IIIIIIIIII', *fields)
    ident = b'\x7fELF' + bytes([2 if elf64 else 1, 1, 1]) + b'\0' * 9
    if elf64:
        header = ident + struct.pack('<HHIQQQIHHHHHH', 3, machine, 1, 0, 0, shoff, 0,
                                     64, 56, 0, 64, len(payloads), 3)
    else:
        header = ident + struct.pack('<HHIIIIIHHHHHH', 3, machine, 1, 0, 0, shoff, 0,
                                     52, 32, 0, 40, len(payloads), 3)
    return header + body + sections


def uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def build_trie(names: list[str]) -> bytes:
    # Root has one edge per name; each child is terminal with no children.
    # Child offsets are fixed-width (2-byte ULEB) so the layout is computable.
    root_edges = []
    children = b''
    child_nodes = []
    for _ in names:
        child_nodes.append(b'\x02\x00\x00\x00')  # terminal size 2 (flags, addr), 0 children
    root_size = 1 + 1 + sum(len(name.encode()) + 1 + 2 for name in names)
    cursor = root_size
    for name, node in zip(names, child_nodes):
        root_edges.append(name.encode() + b'\0' + bytes([0x80 | (cursor & 0x7F), cursor >> 7]))
        children += node
        cursor += len(node)
    return b'\x00' + bytes([len(names)]) + b''.join(root_edges) + children


def build_macho(exports: list[str], *, cpu: int = 0x0100000C, platform: int = 1,
                use_trie: bool = True, undefined: list[str] = (),
                segment: bytes = b'__TEXT', section: bytes = b'__text', flags: int = 0) -> bytes:
    commands = []
    # LC_BUILD_VERSION: cmd, cmdsize, platform, minos, sdk, ntools
    commands.append(struct.pack('<IIIIII', 0x32, 24, platform, 0, 0, 0))
    commands.append(struct.pack('<II16sQQQQIIII', 0x19, 152, segment, 0, 16, 2048, 16, 7, 5, 1, 0)
                    + struct.pack('<16s16sQQIIIIIIII', section, segment, 0, 16, 2048,
                                  0, 0, 0, flags, 0, 0, 0))
    linkedit_start = 4096
    if use_trie:
        trie = build_trie(exports)
        commands.append(struct.pack('<IIII', 0x80000033, 16, linkedit_start, len(trie)))
        linkedit = trie
    else:
        names = list(exports) + list(undefined)
        table, offsets = strtab(names)
        symbols = b''
        for name, offset in zip(names, offsets):
            n_type = 0x01 if name in undefined else 0x0F  # N_EXT | (N_UNDF or N_SECT)
            symbols += struct.pack('<IBBhQ', offset, n_type, 0 if name in undefined else 1, 0, 0x1000)
        commands.append(struct.pack('<IIIIII', 0x2, 24, linkedit_start, len(names),
                                    linkedit_start + len(symbols), len(table)))
        linkedit = symbols + table
    load = b''.join(commands)
    header = struct.pack('<IiiIIIII', 0xFEEDFACF, cpu, 0, 6, len(commands), len(load), 0, 0)
    body = header + load
    return body + b'\0' * (linkedit_start - len(body)) + linkedit


def build_fat(slices: list[tuple[int, bytes]]) -> bytes:
    header = struct.pack('>II', 0xCAFEBABE, len(slices))
    cursor = 4096
    entries = b''
    payload = b''
    for cpu, data in slices:
        entries += struct.pack('>iiIII', cpu, 0, cursor, len(data), 12)
        payload += data + b'\0' * ((-len(data)) % 4096)
        cursor += len(data) + ((-len(data)) % 4096)
    head = header + entries
    return head + b'\0' * (4096 - len(head)) + payload


def build_pe(exports: list[str], *, machine: int = 0x8664, ordinal_only: int = 0,
             debug_entries: tuple[tuple[int, bytes], ...] = (), section_name: bytes = b'.edata') -> bytes:
    section_rva, section_raw = 0x1000, 0x200
    names_blob = b''
    name_rvas = []
    directory_size = 40
    functions = len(exports) + ordinal_only
    eat = directory_size
    npt = eat + 4 * functions
    ordinals = npt + 4 * len(exports)
    strings = ordinals + 2 * len(exports)
    for name in exports:
        name_rvas.append(section_rva + strings + len(names_blob))
        names_blob += name.encode() + b'\0'
    directory = struct.pack('<IIHHIIIIIII', 0, 0, 0, 0, 0, 1, functions, len(exports),
                            section_rva + eat, section_rva + npt, section_rva + ordinals)
    section = (directory + struct.pack(f'<{functions}I', *([0x2000] * functions)) +
               struct.pack(f'<{len(exports)}I', *name_rvas) +
               struct.pack(f'<{len(exports)}H', *range(len(exports))) + names_blob)
    pe32 = machine == 0x14C
    data_dir = 96 if pe32 else 112
    optional = bytearray(data_dir + 16 * 8)
    struct.pack_into('<H', optional, 0, 0x10B if pe32 else 0x20B)
    struct.pack_into('<I', optional, data_dir - 4, 16)
    struct.pack_into('<II', optional, data_dir, section_rva, len(section))
    if debug_entries:
        size = len(debug_entries) * 28
        struct.pack_into('<II', optional, data_dir + 6 * 8, section_rva + len(section), size)
        entries = payload = b''
        for kind, content in debug_entries:
            offset = len(section) + size + len(payload)
            entries += struct.pack('<IIHHIIII', 0, 0, 0, 0, kind, len(content),
                                   section_rva + offset, section_raw + offset)
            payload += content
        section += entries + payload
    strings = b''
    if len(section_name) > 8:
        strings = struct.pack('<I', 5 + len(section_name)) + section_name + b'\0'
        section_name = b'/4'
    symptr = section_raw + len(section) if strings else 0
    coff = struct.pack('<HHIIIHH', machine, 1, 0, symptr, 0, len(optional), 0x2022)
    section_header = section_name.ljust(8, b'\0') + struct.pack('<IIIIIIHHI', len(section), section_rva,
                                                  len(section), section_raw, 0, 0, 0, 0, 0x40000040)
    dos = bytearray(0x40)
    dos[:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3C, 0x40)
    head = bytes(dos) + b'PE\0\0' + coff + bytes(optional) + section_header
    return head + b'\0' * (section_raw - len(head)) + section + strings


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        for name, data in sorted(entries.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    return buffer.getvalue()


def tar_gz_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
        for name, data in sorted(entries.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class ParserTest(unittest.TestCase):
    def test_elf_detects_debug_payloads_without_debug_info_section(self):
        for name in ('.debug_line', '.debug_line_str', '.debug_str', '.debug_abbrev', '.debug_frame',
                     '.debug_info.dwo', '.zdebug_line', '.zdebug_str', '.zdebug_info', '.stab',
                     '.stabstr', '.stab.excl', '.stab.indexstr', '.gnu_debugdata', '.gdb_index',
                     '.gnu.linkonce.wi.unit', '.debug', '.line', '.ctf', '.BTF', '.BTF.ext'):
            with self.subTest(name=name):
                parsed = inv.parse_elf(build_elf([], extra_sections=(name,)))
                self.assertIs(parsed['debug_info'], True)
                self.assertIs(parsed['elf_debug_info'], True)

    def test_elf_external_references_unwind_and_empty_sections_are_clean(self):
        external = ('.gnu_debuglink', '.gnu_debugaltlink', '.debug_sup', '.zdebug_sup',
                    '.note.gnu.build-id', '.eh_frame', '.eh_frame_hdr', '.stable', '.debugger')
        self.assertIs(inv.parse_elf(build_elf([], extra_sections=external))['debug_info'], False)
        for field, value in ((4, 8), (32, 0)):  # SHT_NOBITS or an empty .debug_info
            data = bytearray(build_elf([], debug=True))
            struct.pack_into('<I', data, len(data) - 64 + field, value)
            self.assertIs(inv.parse_elf(data)['debug_info'], False)
        data = bytearray(build_elf([], debug=True))
        struct.pack_into('<Q', data, len(data) - 64 + 24, len(data))
        with self.assertRaises(inv.FormatError):
            inv.parse_elf(data)

    def test_elf64_exports_skip_hidden_and_undefined(self):
        data = build_elf(['shorebird_init', 'Dart_Initialize', 'JNI_OnLoad', '_RNvCs1_7updater4main'],
                         hidden=['internal_hidden'], undefined=['malloc'], android=True)
        parsed = inv.parse_elf(data)
        self.assertEqual(parsed['arch'], 'arm64')
        self.assertEqual(parsed['os'], 'android')
        self.assertEqual(sorted(parsed['exports']),
                         ['Dart_Initialize', 'JNI_OnLoad', '_RNvCs1_7updater4main', 'shorebird_init'])

    def test_elf32_arm(self):
        parsed = inv.parse_elf(build_elf(['JNI_OnLoad', 'SSL_new'], elf64=False, machine=40))
        self.assertEqual((parsed['arch'], parsed['os']), ('arm', None))
        self.assertEqual(sorted(parsed['exports']), ['JNI_OnLoad', 'SSL_new'])

    def test_macho_trie_and_symtab(self):
        for use_trie in (True, False):
            with self.subTest(use_trie=use_trie):
                data = build_macho(['_shorebird_init', '_FlutterEngineRun'], platform=2, use_trie=use_trie,
                                   undefined=['_free'])
                self.assertEqual(inv.detect_format(data), 'macho')
                parsed = inv.parse_macho(data)
                self.assertEqual((parsed['arch'], parsed['os']), ('arm64', 'ios'))
                self.assertEqual(sorted(parsed['exports']), ['_FlutterEngineRun', '_shorebird_init'])
                self.assertIs(parsed['debug_info'], False)

    def test_macho_debug_metadata(self):
        for kwargs in ({'segment': b'__DWARF'}, {'section': b'__debug_info'},
                       {'section': b'__zdebug_info'}, {'flags': 0x02000000}):
            with self.subTest(kwargs=kwargs):
                self.assertIs(inv.parse_macho(build_macho([], **kwargs))['debug_info'], True)
        stab = bytearray(build_macho(['_a'], use_trie=False))
        stab[4096 + 4] = 0x64  # N_SO
        parsed = inv.parse_macho(stab)
        self.assertIs(parsed['debug_info'], True)
        self.assertEqual(parsed['exports'], [])

    def test_macho_export_trie_does_not_hide_stabs_debug_map(self):
        # The signed release had N_FUN, N_STSYM, N_GSYM, N_SO and N_OSO records.
        for kind in (0x24, 0x26, 0x20, 0x64, 0x66):
            with self.subTest(kind=kind):
                data = bytearray(build_macho(['_shorebird_init']))
                count, size = struct.unpack_from('<II', data, 16)
                struct.pack_into('<II', data, 16, count + 1, size + 24)
                struct.pack_into('<IIIIII', data, 32 + size, 0x2, 24, len(data), 1, len(data) + 16, 3)
                data.extend(struct.pack('<IBBhQ', 1, kind, 0, 0, 0) + b'\0x\0')
                parsed = inv.parse_macho(data)
                self.assertIs(parsed['debug_info'], True)
                self.assertEqual(parsed['exports'], ['_shorebird_init'])

    def test_macho_rejects_truncated_commands_sections_and_exports(self):
        for offset, value in ((20, 24), (56 + 4, 8), (56 + 64, 99),
                              (56 + 72 + 48, 0xfffffff0), (56 + 152 + 12, 0xffffffff)):
            with self.subTest(offset=offset):
                data = bytearray(build_macho([], section=b'__debug_info'))
                struct.pack_into('<I', data, offset, value)
                with self.assertRaises(inv.FormatError):
                    inv.parse_macho(data)

    def test_fat_macho_and_java_class_are_distinguished(self):
        fat = build_fat([(0x0100000C, build_macho(['_a'])), (0x01000007, build_macho(['_b'], cpu=0x01000007))])
        self.assertEqual(inv.detect_format(fat), 'macho-fat')
        self.assertEqual(len(inv.macho_slices(fat)), 2)
        java_class = b'\xca\xfe\xba\xbe\x00\x00\x00\x34' + b'\0' * 64
        self.assertIsNone(inv.detect_format(java_class))

    def test_pe_exports(self):
        data = build_pe(['FlutterDesktopEngineCreate', 'shorebird_init'], machine=0xAA64, ordinal_only=2)
        self.assertEqual(inv.detect_format(data), 'pe')
        parsed = inv.parse_pe(data)
        self.assertEqual((parsed['arch'], parsed['os'], parsed['pe_is_dll']), ('arm64', 'windows', True))
        self.assertEqual(parsed['exports'], ['FlutterDesktopEngineCreate', 'shorebird_init'])
        self.assertEqual(parsed['pe_ordinal_only_exports'], 2)
        self.assertIs(parsed['debug_info'], False)

    def test_pe_debug_directories_distinguish_external_pdb_from_embedded_data(self):
        for machine in (0x14C, 0x8664, 0xAA64):
            with self.subTest(machine=machine):
                external = ((2, b'RSDS' + bytes(20) + b'flutter_windows.pdb\0'),
                            (2, b'NB10' + bytes(12) + b'legacy.pdb\0'), (16, b''))
                parsed = inv.parse_pe(build_pe(['shorebird_init'], machine=machine, debug_entries=external))
                self.assertIs(parsed['debug_info'], False)
                self.assertEqual(parsed['exports'], ['shorebird_init'])
                for entry in ((1, bytes(32)), (17, b'MPDB' + bytes(32)), (2, b'NB09' + bytes(32))):
                    data = build_pe([], machine=machine, debug_entries=external + (entry,))
                    self.assertIs(inv.parse_pe(data)['debug_info'], True)

    def test_pe_debug_sections_include_long_coff_names(self):
        for name in (b'.debug', b'.debug$S', b'.debug_info', b'.zdebug_line', b'.stabstr'):
            with self.subTest(name=name):
                self.assertIs(inv.parse_pe(build_pe([], section_name=name))['debug_info'], True)

    def test_pe_rejects_invalid_directory_bounds_and_unmeasured_records(self):
        for entry in ((2, b'RSDS'), (2, b'RSDS' + bytes(20) + b'unterminated'),
                      (17, b'not a pdb'), (404, b'unknown')):
            with self.subTest(entry=entry), self.assertRaises(inv.FormatError):
                inv.parse_pe(build_pe([], debug_entries=(entry,)))
        debug_dir = 0x40 + 24 + 112 + 6 * 8
        first_entry = 0x200 + 40
        for offset, value in ((debug_dir, 0xffffffff), (debug_dir + 4, 27),
                              (first_entry + 24, 0xffffff00), (first_entry + 20, 0x1000),
                              (0x40 + 24 + 108, 100)):
            with self.subTest(offset=offset):
                data = bytearray(build_pe([], debug_entries=((1, bytes(32)),)))
                struct.pack_into('<I', data, offset, value)
                with self.assertRaises(inv.FormatError):
                    inv.parse_pe(data)

    def test_non_binaries_are_ignored(self):
        for data in (b'', b'MZ', b'#!/bin/sh\n', b'\x7fELX' + b'\0' * 60):
            self.assertIsNone(inv.detect_format(data))


class SummaryTest(unittest.TestCase):
    def test_categories_and_digest(self):
        summary = inv.summarize_exports(
            ['_shorebird_init', '_Dart_Initialize', '_SSL_new', '__RNvCs1_7updater4main',
             '__ZdlPv', '_custom', '_shorebird_init'], strip_underscore=True)
        counts = summary['export_counts']
        self.assertEqual(summary['export_count'], 6)
        self.assertEqual((counts['shorebird'], counts['dart_api'], counts['boringssl'],
                          counts['rust_internal'], counts['cxx_mangled'], counts['other']),
                         (1, 1, 1, 1, 1, 1))
        self.assertEqual(summary['exports_by_category']['shorebird'], ['_shorebird_init'])
        self.assertNotIn('rust_internal', summary['exports_by_category'])
        again = inv.summarize_exports(reversed(['_shorebird_init', '_Dart_Initialize', '_SSL_new',
                                                '__RNvCs1_7updater4main', '__ZdlPv', '_custom']),
                                      strip_underscore=True)
        self.assertEqual(again['export_list_sha256'], summary['export_list_sha256'])


class ClassificationTest(unittest.TestCase):
    def test_routes(self):
        engine_route = f'mirror/shorebird/flutter_infra_release/flutter/{ENGINE}/android-arm64-release/artifacts.zip'
        self.assertEqual(inv.route_path(['a.tar.gz', engine_route, 'libflutter.so']),
                         'flutter_infra_release/flutter/$engine/android-arm64-release/artifacts.zip')
        release = inv.classify_route('flutter_infra_release/flutter/$engine/android-arm64-release/artifacts.zip')
        self.assertEqual((release['origin'], release['official_substitution'], release['published_override']),
                         ('custom-toolchain', 'forbidden', True))
        debug = inv.classify_route('flutter_infra_release/flutter/$engine/android-arm64/artifacts.zip')
        self.assertEqual(debug['official_substitution'], 'allowed-if-unchanged')
        self.assertFalse(debug['published_override'])
        maven = inv.route_path([f'm/download.flutter.io/io/flutter/arm64_v8a_release/1.0.0-{ENGINE}/'
                                f'arm64_v8a_release-1.0.0-{ENGINE}.jar'])
        self.assertEqual(inv.classify_route(maven)['official_substitution'], 'forbidden')
        self.assertEqual(inv.classify_route(None)['official_substitution'], 'not-routed')

    def test_roles_and_os(self):
        self.assertEqual(inv.classify_role(['x/symbols.zip', 'libflutter.so'], 'libflutter.so'), 'debug-symbols')
        self.assertEqual(inv.classify_role(['x/artifacts.zip', 'libflutter.so'], 'libflutter.so'), 'runtime')
        self.assertEqual(inv.classify_role(['x/artifacts.zip', 'gen_snapshot'], 'gen_snapshot'), 'host-tool')
        self.assertEqual(inv.infer_os(['x/a.jar', 'lib/arm64-v8a/libflutter.so'], 'android', 'elf'), 'android')
        # A host gen_snapshot inside an android-*-release archive has no NDK note.
        self.assertEqual(inv.infer_os(['android-engine/linux-x64.zip', 'gen_snapshot'], None, 'elf'), 'linux')
        self.assertEqual(inv.infer_os(['a'], None, 'macho'), 'unknown')

    def test_requires_custom_rule_mirrors_artifact_proxy(self):
        source = ROOT / 'shorebird/packages/artifact_proxy/lib/src/artifact_proxy.dart'
        if not source.exists():
            self.skipTest('shorebird submodule not checked out')
        text = source.read_text(encoding='utf-8')
        for fragment in ("r'/dart-sdk-[^/]+\\.zip$'", "'/font-subset.zip'", "'/flutter_patched_sdk_product.zip'",
                         "'/(?:android-[^/]+|ios|darwin(?:-[^/]+)?|linux-[^/]+)-release/'",
                         "r'/windows-[^/]+/windows-[^/]+-flutter\\.zip$'", "'/io/flutter/[^/]+_release/'"):
            self.assertIn(fragment, text, 'artifact_proxy custom-route rule changed; update REQUIRES_CUSTOM_ROUTE')


class EndToEndTest(unittest.TestCase):
    def test_zip_permission_only_modes_include_bad_runtime_but_skip_special_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with zipfile.ZipFile(root / 'engines.zip', 'w') as archive:
                archive.writestr('good/libflutter.so', build_elf(['shorebird_init'], android=True))
                bad = zipfile.ZipInfo('bad/libflutter.so')
                bad.external_attr = 0o600 << 16
                archive.writestr(bad, b'unmeasured')
                for kind in (stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFDIR):
                    info = zipfile.ZipInfo(f'{kind}/libflutter.so')
                    info.external_attr = (kind | 0o755) << 16
                    archive.writestr(info, b'ignored')
                folder = zipfile.ZipInfo('dos/libflutter.so')
                folder.external_attr = 0x10
                archive.writestr(folder, b'ignored')
                archive.writestr('folder/libflutter.so/', b'ignored')
            result = inv.inventory([root], root)
            self.assertEqual([r['container'][-1] for r in result['records']], ['good/libflutter.so'])
            self.assertEqual([e['path'][-1] for e in result['errors']], ['bad/libflutter.so'])

    def test_debug_info_per_universal_slice_and_pe_in_both_inventory_views(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'FlutterMacOS').write_bytes(build_fat([
                (0x0100000C, build_macho([], segment=b'__DWARF')),
                (0x01000007, build_macho([], cpu=0x01000007)),
            ]))
            (root / 'flutter_windows.dll').write_bytes(build_pe([], section_name=b'.debug_info'))
            result = inv.inventory([root], root)
            self.assertEqual(result['errors'], [])
            for key in ('records', 'unique_binaries'):
                measured = {(r['os'], r['arch']): r['debug_info'] for r in result[key]}
                self.assertEqual(measured, {('macos', 'arm64'): True, ('macos', 'x64'): False,
                                            ('windows', 'x64'): True})

    def test_malformed_runtime_and_universal_slice_are_not_silently_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'FlutterMacOS').write_bytes(build_fat([(0x01000007, build_macho([]))]))
            (root / 'Flutter').write_bytes(build_fat([(0x0100000C, build_macho([]))])[:40])
            (root / 'flutter_windows.dll').write_bytes(b'MZ')
            result = inv.inventory([root], root)
            self.assertEqual(len(result['errors']), 3)
            self.assertEqual(result['records'], [])

    def build_tree(self, root: Path) -> None:
        engine = root / 'android-engine-arm64'
        engine.mkdir()
        lib = build_elf(['JNI_OnLoad', 'shorebird_init', '_RNvCs1_7updater4main'], android=True, debug=True)
        artifacts = zip_bytes({'libflutter.so': lib, 'README': b'text'})
        # The same unstripped bytes staged as the symbols copy; plus a class file.
        symbols = zip_bytes({'libflutter.so': lib})
        jar = zip_bytes({'lib/arm64-v8a/libflutter.so': lib,
                         'io/flutter/Foo.class': b'\xca\xfe\xba\xbe\x00\x00\x00\x34' + b'\0' * 32})
        mirror = f'android-engine/mirror/shorebird/flutter_infra_release/flutter/{ENGINE}/android-arm64-release'
        (engine / 'android-engine-arm64.tar.gz').write_bytes(tar_gz_bytes({
            f'{mirror}/artifacts.zip': artifacts,
            f'{mirror}/symbols.zip': symbols,
            'android-engine/artifacts.zip': artifacts,
            'android-engine/arm64_v8a_release.jar': jar,
            'android-engine/gen_snapshot_arm64': build_elf([], machine=62),
        }))
        windows = root / 'windows-engine-x64'
        windows.mkdir()
        (windows / 'flutter_windows.dll').write_bytes(build_pe(['FlutterDesktopEngineCreate', 'shorebird_init']))

    def test_inventory_is_deterministic_and_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.build_tree(root)
            inputs = [root / 'windows-engine-x64', root / 'android-engine-arm64']
            first = inv.inventory(inputs, root)
            second = inv.inventory(list(reversed(inputs)), root)
            self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
            self.assertEqual(first['errors'], [])
            self.assertEqual(first['record_count'], 6)
            by_role = {(entry['role'], entry['os']): entry for entry in first['unique_binaries']}
            runtime = by_role[('runtime', 'android')]
            self.assertEqual(runtime['occurrences'], 4)
            self.assertEqual(runtime['roles'], ['debug-symbols', 'runtime'])
            self.assertTrue(runtime['debug_info'])
            self.assertEqual(runtime['official_substitution'], ['forbidden'])
            self.assertEqual(runtime['export_counts']['shorebird'], 1)
            self.assertEqual(runtime['export_counts']['rust_internal'], 1)
            host = by_role[('host-tool', 'linux')]
            self.assertEqual((host['arch'], host['official_substitution']), ('x64', ['not-routed']))
            windows = by_role[('runtime', 'windows')]
            self.assertEqual((windows['arch'], windows['official_substitution']), ('x64', ['not-routed']))

    def test_cli_writes_canonical_json_with_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.build_tree(root)
            output = root / 'out' / 'inventory.json'
            output.parent.mkdir()
            status = inv.main([str(root / 'android-engine-arm64'), '--output', str(output),
                               '--source', 'ci_run=1', '--source', 'commit=abc'])
            self.assertEqual(status, 0)
            data = json.loads(output.read_text())
            self.assertEqual(data['source'], {'ci_run': '1', 'commit': 'abc'})
            self.assertEqual(output.read_text(), json.dumps(data, indent=1, sort_keys=True) + '\n')

    def test_corrupt_archive_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bad = root / 'bad'
            bad.mkdir()
            (bad / 'broken.zip').write_bytes(b'PK\x03\x04not a zip')
            result = inv.inventory([bad], root)
            self.assertEqual(len(result['errors']), 1)
            self.assertEqual(inv.main([str(bad), '--output', str(root / 'o.json')]), 1)


if __name__ == '__main__':
    unittest.main()

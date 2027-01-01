"""Exercise ARM64 /MD staging with synthetic PE files and simulated Windows tools."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import windows_arm64_runtime as runtime


def pe(machine=0xaa64, *, dll=True):
    header = bytearray(512)
    header[:2] = b'MZ'
    struct.pack_into('<I', header, 0x3c, 128)
    struct.pack_into('<4sHHIIIHHH', header, 128, b'PE\0\0', machine, 1, 0, 0, 0, 240,
                     0x2002 if dll else 2, 0x20b)
    return bytes(header)


def dependents(*names):
    return ('Microsoft (R) COFF/PE Dumper Version 14.50.35719.0\r\n\r\n'
            'Dump of file C:\\Users\\private\\runner.dll\r\n\r\n'
            'File Type: EXECUTABLE IMAGE\r\n\r\n'
            '  Image has the following dependencies:\r\n' +
            ''.join(f'    {name}\r\n' for name in names) +
            '\r\n  Summary\r\n\r\n        1000 .data\r\n').encode('ascii')


class RuntimeTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.system = root / 'Windows/System32'
        self.shell = self.system / 'WindowsPowerShell/v1.0/powershell.exe'
        self.shell.parent.mkdir(parents=True)
        self.shell.touch()
        self.modules = self.shell.parent / 'Modules'
        manifest = self.modules / 'Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1'
        manifest.parent.mkdir(parents=True)
        manifest.touch()
        self.vs = root / 'Selected VS'
        self.tools = self.vs / 'VC/Tools/MSVC/14.50.35719'
        self.link = self.tools / 'bin/HostARM64/ARM64/link.exe'
        self.link.parent.mkdir(parents=True)
        self.link.write_bytes(pe(dll=False))
        self.version = self.vs / 'VC/Redist/MSVC/14.50.35720'
        self.crt = self.version / 'arm64/Microsoft.VC145.CRT'
        self.crt.mkdir(parents=True)
        self.env = dict(GYP_MSVS_OVERRIDE_PATH=str(self.vs), VCToolsInstallDir=str(self.tools),
                        VCToolsRedistDir=str(self.version), NATIVE_BUILD_LINKER=str(self.link),
                        LINK='private', GITHUB_TOKEN='private')
        self.runner = root / 'bundle/runner.exe'
        self.bundle = self.runner.parent
        self.bundle.mkdir()
        self.runner.write_bytes(pe(dll=False))
        self.msvcp = self.crt / 'msvcp140.dll'
        self.vcrt = self.crt / 'vcruntime140.dll'
        self.msvcp.write_bytes(pe() + b'msvcp')
        self.vcrt.write_bytes(pe() + b'vcrt')
        (self.crt / 'concrt140.dll').write_bytes(pe())
        self.dumps = {
            self.runner: dependents('KERNEL32.dll', 'MSVCP140.dll'),
            self.msvcp: dependents('VCRUNTIME140.dll', 'api-ms-win-crt-runtime-l1-1-0.dll'),
            self.vcrt: dependents('KERNEL32.dll', 'msvcp140.dll'),
        }
        self.signed = []
        self.inspected = []
        self.bad_signer = None
        self.enterContext(patch.object(runtime, '_system32', return_value=self.system))
        self.run = self.enterContext(patch.object(runtime.subprocess, 'run', side_effect=self.simulate))
        self.out = self.enterContext(redirect_stdout(io.StringIO()))

    def simulate(self, args, *, env, **kwargs):
        self.assertNotIn('LINK', env)
        self.assertNotIn('GITHUB_TOKEN', env)
        self.assertEqual(env['PATH'], str(self.system))
        if Path(args[0]) == self.shell:
            self.assertEqual(env['PSModulePath'], str(self.modules))
            self.assertIn(r'Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1"',
                          args[-1])
            self.assertIn(r'Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath', args[-1])
            self.assertIn("SignatureType -ne 'Authenticode'", args[-1])
            self.assertIn("Status -ne 'Valid'", args[-1])
            self.assertIn('O=Microsoft Corporation', args[-1])
            dll = Path(env['SB_CRT_DLL'])
            self.signed.append(dll)
            return subprocess.CompletedProcess(args, int(dll == self.bad_signer), b'', b'private')
        self.assertEqual(args[:4], [str(self.link), '/dump', '/nologo', '/dependents'])
        image = Path(args[4])
        self.inspected.append(image)
        return subprocess.CompletedProcess(args, 0, self.dumps[image], b'private')

    def stage(self):
        return runtime.stage_arm64_runtime(self.runner, env=self.env)

    def rejected(self, reason):
        with self.assertRaisesRegex(RuntimeError, reason) as exc:
            self.stage()
        diagnostic = self.out.getvalue().splitlines()[-1]
        self.assertEqual(json.loads(diagnostic)['error'], str(exc.exception))
        self.assertNotIn('private', diagnostic)
        self.assertNotIn(self.vs.name, diagnostic)

    def test_recursive_release_imports_engine_and_pre_stage_presence(self):
        engine = self.bundle / 'flutter_windows.dll'
        engine.write_bytes(pe())
        extra = self.crt / 'vcruntime140_1.dll'
        extra.write_bytes(pe() + b'vcrt1')
        (self.system / self.vcrt.name).write_bytes(pe())
        self.dumps[engine] = dependents('VCRUNTIME140_1.dll', 'USER32.dll')
        self.dumps[extra] = dependents('VCRUNTIME140.dll')
        self.dumps[self.runner] = dependents('flutter_windows.dll', 'msvcp140.DLL', 'KERNEL32.dll')
        result = self.stage()
        self.assertEqual(json.loads(self.out.getvalue()), result)
        self.assertNotIn('private', self.out.getvalue())
        self.assertCountEqual(self.inspected, self.dumps)
        self.assertCountEqual(self.signed, [self.msvcp, self.vcrt, extra])
        self.assertEqual(result['staged'], sorted(source.name for source in self.signed))
        for source in self.signed:
            self.assertEqual((self.bundle / source.name).read_bytes(), source.read_bytes())
        self.assertFalse((self.bundle / 'concrt140.dll').exists())
        imports = {item['name']: item for item in result['imports']}
        self.assertEqual(imports[self.vcrt.name], dict(name=self.vcrt.name, bundle=False,
                                                       system32=True, staged=True))
        self.assertTrue(imports[engine.name]['bundle'])
        self.assertFalse(imports['kernel32.dll']['staged'])

    def test_cli_probe_without_engine_with_toolset_matched_redist(self):
        del self.env['VCToolsRedistDir'], self.env['NATIVE_BUILD_LINKER']
        (self.version.parent / '14.40.12345').mkdir()
        with patch.object(sys, 'argv', ['stage', str(self.runner)]), patch.object(runtime.os, 'environ', self.env):
            self.assertEqual(runtime.main(), 0)
        self.assertEqual(json.loads(self.out.getvalue())['staged'], [self.msvcp.name, self.vcrt.name])

    def test_delay_load_dll_and_path_in_dump_header(self):
        dump = dependents('KERNEL32.dll').decode().replace(
            '  Summary', '  Image has the following delay load dependencies:\r\n    VCRUNTIME140.dll\r\n  Summary')
        self.assertEqual(runtime._parse_dependents(dump), {'kernel32.dll', 'vcruntime140.dll'})

    def test_unparseable_imports_paths_debug_and_missing_dynamic_crt_fail(self):
        for output, reason in [(b'garbled private', 'No DLL imports'), (dependents('..\\private.dll'), 'Invalid DLL'),
                               (dependents('MSVCP140D.dll'), 'debug CRT'),
                               (dependents('KERNEL32.dll'), 'at least one')]:
            with self.subTest(output=output):
                self.dumps[self.runner] = output
                self.rejected(reason)

    def test_ambiguous_version_or_crt_directory(self):
        (self.version.parent / '14.50.35721').mkdir()
        del self.env['VCToolsRedistDir']
        self.rejected('ambiguous Visual Studio')
        self.env['VCToolsRedistDir'] = str(self.version)
        (self.crt.parent / 'Microsoft.VC143.CRT').mkdir()
        self.rejected('ambiguous ARM64')

    def test_wrong_redist_root_or_linker(self):
        self.env['VCToolsRedistDir'] = str(self.vs.parent / 'private/VC/Redist/MSVC/14.50.35720')
        self.rejected('redistributable directory')
        self.env['NATIVE_BUILD_LINKER'] = str(self.tools / 'bin/Hostx64/ARM64/link.exe')
        self.rejected('native linker')
        self.run.assert_not_called()

    def test_explicit_redist_must_match_selected_toolset_series(self):
        for stale in ['14.39.33519', '14.51.35720', 'v143']:
            with self.subTest(stale=stale):
                self.env['VCToolsRedistDir'] = str(self.version.parent / stale)
                self.rejected('redistributable directory')
        self.run.assert_not_called()
        selected = self.version.rename(self.version.parent / 'v145')
        self.env['VCToolsRedistDir'] = str(selected)
        self.assertEqual(runtime._toolchain({k.upper(): v for k, v in self.env.items()}),
                         (self.link, selected / 'arm64' / self.crt.name))

    def test_missing_or_redirected_import(self):
        self.vcrt.unlink()
        self.rejected('missing or redirected')
        self.vcrt.symlink_to(self.msvcp)
        self.rejected('missing or redirected')
        self.assertFalse((self.bundle / self.msvcp.name).exists())

    def test_missing_engine(self):
        self.dumps[self.runner] = dependents('flutter_windows.dll', 'msvcp140.dll')
        self.rejected('missing or redirected')

    def test_invalid_signature_rejects_entire_set(self):
        self.bad_signer = self.vcrt
        self.rejected('Microsoft Authenticode')
        self.assertNotIn(self.vcrt, self.inspected)
        self.assertEqual(list(self.bundle.iterdir()), [self.runner])

    def test_wrong_machine_and_image_type(self):
        for image in [pe(0x8664), pe(0xa641), pe(0x14c), pe(dll=False)]:
            with self.subTest(image=image):
                self.msvcp.write_bytes(image)
                self.rejected('native ARM64')
        self.assertFalse(self.signed)

    def test_never_overwrite_even_identical_existing_dll(self):
        existing = self.bundle / self.vcrt.name
        existing.write_bytes(self.vcrt.read_bytes())
        self.rejected('already exists')
        self.assertEqual(existing.read_bytes(), self.vcrt.read_bytes())
        self.assertFalse((self.bundle / self.msvcp.name).exists())

    def test_changed_source_cannot_leave_partial_bundle(self):
        def substitute(*args, **kwargs):
            result = self.simulate(*args, **kwargs)
            if self.vcrt in self.inspected:
                self.vcrt.write_bytes(pe() + b'changed')
            return result

        self.run.side_effect = substitute
        self.rejected('differs from the verified source')
        self.assertEqual(list(self.bundle.iterdir()), [self.runner])

    def test_cli_failure_has_no_raw_exception_or_path(self):
        self.run.side_effect = OSError('C:\\Users\\private')
        with patch.object(sys, 'argv', ['stage', str(self.runner)]), patch.object(runtime.os, 'environ', self.env):
            self.assertEqual(runtime.main(), 1)
        self.assertNotIn('private', self.out.getvalue())
        self.assertIn('error', json.loads(self.out.getvalue()))


if __name__ == '__main__':
    unittest.main()

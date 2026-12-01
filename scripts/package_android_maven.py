#!/usr/bin/env python3
"""Package built Android JARs using Flutter's public POM generator."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
import xml.etree.ElementTree as ET

from artifact_routes import MAVEN_MODULES

_POM_NS = '{http://maven.apache.org/POM/4.0.0}'


def check_pom(path: Path, module: str, version: str) -> set[str]:
    data = path.read_bytes()
    text = data.decode('utf-8')
    if len(data) > 1024 * 1024 or '<!DOCTYPE' in text or '<!ENTITY' in text:
        raise ValueError(f'{path}: unsafe Maven POM')
    pom = ET.fromstring(text)
    if pom.tag != _POM_NS + 'project':
        raise ValueError(f'{path}: expected a Maven POM project')

    def field(element: ET.Element, name: str) -> str:
        tags = element.findall(_POM_NS + name)
        if len(tags) != 1 or not tags[0].text or list(tags[0]):
            raise ValueError(f'{path}: expected one literal {name}')
        return tags[0].text.strip()

    # These elements can redirect resolution or introduce another dependency graph.
    allowed = {'modelVersion', 'groupId', 'artifactId', 'version', 'packaging', 'dependencies'}
    for tag in pom:
        if tag.tag not in {_POM_NS + name for name in allowed}:
            raise ValueError(f'{path}: unsupported Maven POM element {tag.tag}')
    if field(pom, 'modelVersion') != '4.0.0':
        raise ValueError(f'{path}: unsupported Maven POM version')
    if tuple(field(pom, name) for name in ('groupId', 'artifactId', 'version', 'packaging')) != (
            'io.flutter', module, version, 'jar'):
        raise ValueError(f'{path}: Maven POM coordinates must be io.flutter:{module}:{version} with JAR packaging')
    containers = pom.findall(_POM_NS + 'dependencies')
    if len(containers) > 1:
        raise ValueError(f'{path}: expected at most one dependencies element')
    internal = set()
    coordinates = set()
    for dependency in containers[0] if containers else ():
        if dependency.tag != _POM_NS + 'dependency':
            raise ValueError(f'{path}: unexpected dependency element {dependency.tag}')
        group, name, dependency_version = (field(dependency, key) for key in ('groupId', 'artifactId', 'version'))
        if (group, name) in coordinates or not all(re.fullmatch(r'[A-Za-z0-9_.+-]+', value)
                                                   for value in (group, name, dependency_version)):
            raise ValueError(f'{path}: duplicate or nonliteral Maven dependency')
        coordinates.add((group, name))
        if group == 'io.flutter':
            if name not in MAVEN_MODULES or dependency_version != version:
                raise ValueError(f'{path}: io.flutter dependency must be in the selected release closure')
            if any(tag.tag not in {_POM_NS + key for key in ('groupId', 'artifactId', 'version', 'scope')}
                   for tag in dependency):
                raise ValueError(f'{path}: unsupported io.flutter dependency selector')
            internal.add(name)
    return internal


def check_jar(path: Path) -> None:
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f'missing built Maven JAR: {path}')
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            if not names or len(set(names)) != len(names) or archive.testzip() is not None:
                raise ValueError(f'invalid built Maven JAR: {path}')
    except zipfile.BadZipFile as error:
        raise ValueError(f'invalid built Maven JAR: {path}') from error


def package(out_dir: Path, mirror_root: Path, engine: str, artifact: str,
            include_embedding: bool = False, *, toolchain_id: str | None = None) -> None:
    root = Path(__file__).resolve().parents[1]
    generator = root / 'flutter/engine/src/flutter/tools/androidx/generate_pom_file.py'
    artifacts = [artifact]
    if include_embedding:
        artifacts.append('flutter_embedding_release')
    for name in artifacts:
        jar = out_dir / f'{name}.jar'
        check_jar(jar)
        if toolchain_id is not None and not re.fullmatch(r'sha256:[0-9a-f]{64}', toolchain_id):
            raise ValueError('toolchain_id must use sha256:<64 lowercase hex>')
        version_suffix = f'sb.{toolchain_id[7:]}' if toolchain_id else engine
        version = f'1.0.0-{version_suffix}'
        destination = mirror_root / 'download.flutter.io/io/flutter' / name / version
        destination.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='shorebird-maven-pom-') as tmp:
            command = [sys.executable, str(generator), '--destination', tmp,
                       '--engine-version', version_suffix, '--engine-artifact-id', name]
            if name == 'flutter_embedding_release':
                command.extend(['--include-embedding-dependencies', 'true'])
            subprocess.run(command, check=True)
            sources = {'jar': jar, 'pom': Path(tmp) / f'{name}.pom'}
            if toolchain_id:
                check_pom(sources['pom'], name, version)
            else:
                sources['maven-metadata.xml'] = Path(tmp) / f'{name}.maven-metadata.xml'
            for extension, source in sources.items():
                target = destination / f'{name}-{version}.{extension}'
                shutil.copyfile(source, target)
                if toolchain_id is None:
                    target.with_name(target.name + '.sha1').write_text(
                        hashlib.sha1(target.read_bytes()).hexdigest() + '\n', encoding='ascii')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', required=True, type=Path)
    parser.add_argument('--mirror-root', required=True, type=Path)
    parser.add_argument('--engine-revision', required=True)
    parser.add_argument('--toolchain-id', help='Use the full toolchain-specific release version')
    parser.add_argument('--artifact', required=True,
                        choices=['armeabi_v7a_release', 'arm64_v8a_release', 'x86_64_release'])
    parser.add_argument('--include-embedding', action='store_true')
    args = parser.parse_args()
    package(args.out_dir, args.mirror_root, args.engine_revision, args.artifact,
            args.include_embedding, toolchain_id=args.toolchain_id)


if __name__ == '__main__':
    main()

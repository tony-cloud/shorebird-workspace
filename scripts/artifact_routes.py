"""Route templates shared by catalog validation, packaging and SDK pinning."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

HOSTS = tuple(f'{os}-{arch}' for os in ('darwin', 'linux', 'windows') for arch in ('arm64', 'x64'))
MAVEN_MODULES = ('flutter_embedding_release', 'armeabi_v7a_release', 'arm64_v8a_release', 'x86_64_release')
MAVEN_EXTENSIONS = ('pom', 'jar')
ENGINE_PREFIX = 'flutter_infra_release/flutter/$engine/'
IOS_RELEASE_ROUTE = ENGINE_PREFIX + 'ios-release/artifacts.zip'
APPLE_INTERPRETER_ROUTE = ENGINE_PREFIX + 'darwin-arm64-release/shorebird-interpreter-full.zip'
MATERIAL_FONTS_ROUTE = re.compile(r'flutter_infra_release/flutter/fonts/[0-9a-f]{40}/fonts\.zip')
CATALOG_V4 = 'artifact-catalog.v4.json'
BOOTSTRAP_SOURCES = 'tools/bootstrap-sources.zip'
BOOTSTRAP_PACKAGES = 'tools/bootstrap-packages.zip'

_ENGINE_ROUTE = re.compile(re.escape(ENGINE_PREFIX) + r'[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*')
_MAVEN_ROUTE = re.compile(
    r'download\.flutter\.io/io/flutter/([a-z0-9_]+)/(1\.0\.0-\$engine|1\.0\.0-sb\.\$toolchain)/'
    r'\1-\2\.(pom|jar)')
_PATCH_ROUTE = re.compile(r'tools/patch-([a-z0-9-]+)\.zip')
ANALYZER_ROUTE = re.compile(r'tools/analyze-snapshot-macos-(arm64|x64)(?:-(darwin-(?:arm64|x64)))?')
_HTTPS_BASE = re.compile(r'https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._~+-]+)*')


def safe_https_base(value: str) -> bool:
    if not _HTTPS_BASE.fullmatch(value):
        return False
    try:
        url = urlsplit(value)
        return (url.port != 0 and url.hostname not in ('.', '..')
                and all(part not in ('.', '..') for part in url.path.split('/')))
    except ValueError:
        return False


def toolchain_base(toolchain_id: str) -> str:
    return f'shorebird/toolchains/{toolchain_id.removeprefix("sha256:")}'


def sdk_route(host: str) -> str:
    return f'{ENGINE_PREFIX}dart-sdk-{host}.zip'


def maven_route(name: str, extension: str, *, custom: bool) -> str:
    version = '1.0.0-sb.$toolchain' if custom else '1.0.0-$engine'
    return f'download.flutter.io/io/flutter/{name}/{version}/{name}-{version}.{extension}'


def materialize_route(path: str, revision: str, toolchain_id: str) -> str:
    if _ENGINE_ROUTE.fullmatch(path) or _MAVEN_ROUTE.fullmatch(path):
        return path.replace('$engine', revision).replace('$toolchain', toolchain_id.removeprefix('sha256:'))
    return path


def custom_route(path: str) -> bool:
    if path.startswith('tools/'):
        return True
    if not path.startswith(ENGINE_PREFIX):
        return False
    suffix = path.removeprefix(ENGINE_PREFIX)
    return (suffix.startswith(('dart-sdk-', 'flutter_patched_sdk')) or suffix.endswith('/font-subset.zip')
            or re.match(r'^(?:android-[^/]+|ios|(?:darwin|linux|windows)-[^/]+)-release/', suffix) is not None
            or any(suffix == f'{host}/artifacts.zip' for host in HOSTS))


def validate_route(entry: dict) -> str | None:
    path, host, platform = (entry[name] for name in ('path', 'host', 'platform'))
    custom = entry['class'] == 'custom-toolchain'
    archive = path.endswith('.zip')
    if custom and archive != (entry['members'] is not None):
        return 'custom ZIP archives need a member index and raw objects need null members'
    if not custom and entry['members'] is not None:
        return 'official routes must have null members'
    if _ENGINE_ROUTE.fullmatch(path):
        if any(part in ('.', '..') for part in path.split('/')):
            return 'unsafe engine route segment'
        if not custom and custom_route(path):
            return 'an official artifact must never satisfy a custom route'
        if path == APPLE_INTERPRETER_ROUTE and (
                not entry['required'] or (host, platform) != ('darwin-arm64', 'darwin-arm64')):
            return 'the macOS full interpreter archive must be required and bound to Darwin arm64'
        for sdk_host in HOSTS:
            if path == sdk_route(sdk_host) and (host, platform) != (sdk_host, sdk_host):
                return 'SDK host and platform must match the route'
        return None
    if match := _MAVEN_ROUTE.fullmatch(path):
        module, version = match[1], match[2]
        uses_full_id = version == '1.0.0-sb.$toolchain'
        official_module = re.fullmatch(
            r'(?:flutter_embedding|armeabi_v7a|arm64_v8a|x86_64|x86)_(?:debug|profile)', module)
        if (custom and (not uses_full_id or module not in MAVEN_MODULES)
                or not custom and (uses_full_id or not official_module)):
            return 'Maven route must use the approved module and version template for its origin'
        if host != 'any':
            return 'Maven routes serve every host'
        return None
    if match := _PATCH_ROUTE.fullmatch(path):
        if custom and match[1] in HOSTS and host == platform == match[1]:
            return None
        return 'patch archive host and platform must match its route'
    if match := ANALYZER_ROUTE.fullmatch(path):
        if (custom and platform == f'darwin-{match[1]}'
                and host == (match[2] or 'any')):
            return None
        return 'macOS analyzer must match its Darwin host and target'
    if path in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES):
        if custom and host == platform == 'any' and entry['required']:
            return None
        return 'bootstrap source and dependency ZIPs must be required custom archives for any host and target'
    if custom and path == 'tools/aot-tools.dill' and host == platform == 'any':
        return None
    return 'unknown artifact route template'

"""Check the exported benchmark app before a device run.

The publisher verifies P3/P4 signature and provisioning policy. This additional
check ties the selected device build to its expected bundle, team and App ID.
"""

import argparse
import json
from pathlib import Path
import plistlib
import re
import subprocess


def verify_identity(info, entitlements, bundle, team):
    group_key = 'ShorebirdInstallationKeyAccessGroup'
    if any(key.startswith((name + '-', name + '~'))
           for key in info for name in (group_key, 'CFBundleIdentifier')):
        raise ValueError('Qualified iOS identity keys are not supported')
    if (info.get('CFBundleIdentifier') != bundle or
            not re.fullmatch(r'[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*', bundle)):
        raise ValueError('Wrong bundle identifier')
    group = info.get(group_key)
    if (not isinstance(group, str) or
            not re.fullmatch(r'[A-Z0-9]{10}\.' + re.escape(bundle), group) or
            group != entitlements.get('application-identifier')):
        raise ValueError('Installation key access group does not match the signed App ID')
    if entitlements.get('com.apple.developer.team-identifier') != team:
        raise ValueError('Wrong distribution team')
    if entitlements.get('get-task-allow', False) is not False:
        raise ValueError('Debugging entitlement enabled')
    return dict(bundle_id=bundle, team_id=team, application_identifier=group)


def verify(app, bundle, team):
    requirement = ('anchor apple generic and '
                   'certificate 1[field.1.2.840.113635.100.6.2.1] exists and '
                   'certificate leaf[field.1.2.840.113635.100.6.1.4] exists')
    codesign = '/usr/bin/codesign'
    subprocess.run([codesign, '--verify', '--strict', '--deep',
                    '--all-architectures', app], check=True)
    subprocess.run([codesign, '--verify', '--strict', '--all-architectures',
                    '-R=' + requirement, app], check=True)
    entitlements = plistlib.loads(subprocess.check_output([
        codesign, '-d', '--xml', '--entitlements', '-', app,
    ]))
    profile = plistlib.loads(subprocess.check_output([
        '/usr/bin/security', 'cms', '-D', '-i', app / 'embedded.mobileprovision',
    ]))
    if not profile.get('ProvisionedDevices') or profile.get('ProvisionsAllDevices'):
        raise ValueError('Expected a device-limited distribution profile')
    return verify_identity(plistlib.loads((app / 'Info.plist').read_bytes()),
                           entitlements, bundle, team)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('app', type=Path)
    parser.add_argument('--bundle', default='org.tonycloud.patchPerfBench')
    parser.add_argument('--team', default='43FN6K7B4C')
    args = parser.parse_args()
    print(json.dumps(verify(args.app, args.bundle, args.team)))

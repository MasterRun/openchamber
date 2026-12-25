"""Local Xcode device build. Package one unsigned app without installing it."""

import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parent


def package(work, destination):
    subprocess.run([
        'xcodebuild', '-project', str(ROOT / 'FixtureProbe.xcodeproj'), '-scheme', 'FixtureProbe',
        '-configuration', 'Release', '-sdk', 'iphoneos', '-destination', 'generic/platform=iOS',
        '-derivedDataPath', str(work / 'DerivedData'), 'CODE_SIGNING_ALLOWED=NO',
        'CODE_SIGNING_REQUIRED=NO', 'CODE_SIGN_IDENTITY=', 'build',
    ], cwd=ROOT, check=True)
    app = work / 'DerivedData/Build/Products/Release-iphoneos/FixtureProbe.app'
    info = plistlib.loads((app / 'Info.plist').read_bytes())
    if (info.get('CFBundleExecutable') != 'FixtureProbe' or info.get('DTPlatformName') != 'iphoneos'
            or not os.access(app / 'FixtureProbe', os.X_OK) or (app / '_CodeSignature').exists()
            or (app / 'embedded.mobileprovision').exists()):
        raise RuntimeError('Unexpected device build')
    payload = work / 'Payload'
    payload.mkdir()
    shutil.move(str(app), payload / app.name)
    archive = work / 'FixtureProbe.ipa'
    subprocess.run(['ditto', '-c', '-k', '--norsrc', '--keepParent', str(payload), str(archive)], check=True)
    with ZipFile(archive) as ipa:
        binary = ipa.getinfo('Payload/FixtureProbe.app/FixtureProbe')
        if not (binary.external_attr >> 16) & 0o111 or ipa.testzip() is not None:
            raise RuntimeError('Invalid app archive')
    with destination.open('xb') as output, archive.open('rb') as source:
        shutil.copyfileobj(source, output)


if __name__ == '__main__':
    if sys.platform != 'darwin':
        sys.exit('Requires macOS and Xcode.')
    output = ROOT / 'FixtureProbe.ipa'
    if output.exists():
        sys.exit('Move the previous FixtureProbe.ipa before packaging again.')
    with tempfile.TemporaryDirectory(prefix='FixtureProbe-') as folder:
        package(Path(folder), output)
    print('Built FixtureProbe.ipa')

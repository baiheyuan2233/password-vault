"""Verify a built APK using project-owned readers and the installed Android SDK."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from dex_decode import axml

ANDROID = pathlib.Path(__file__).resolve().parents[1]
ORIGINAL_CERTIFICATE_SHA256 = '5c8478ef2165a1834003bbbe95448fe27ae6d64534a54592f6fd3f05f42d29f4'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('apk', nargs='?', type=pathlib.Path,
                        default=ANDROID / 'app/build/outputs/apk/release/app-release.apk')
    parser.add_argument('--web-dir', type=pathlib.Path, default=ANDROID.parent / 'web')
    parser.add_argument('--sdk', type=pathlib.Path,
                        default=os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT'))
    parser.add_argument('--java', default=str(pathlib.Path(os.environ['JAVA_HOME']) / 'bin/java')
                        if os.environ.get('JAVA_HOME') else 'java')
    parser.add_argument('--certificate', default=ORIGINAL_CERTIFICATE_SHA256)
    parser.add_argument('--report', type=pathlib.Path)
    args = parser.parse_args()
    if args.sdk is None:
        parser.error('Set ANDROID_HOME or provide --sdk for signature/alignment checks')
    build_tools = args.sdk / 'build-tools/34.0.0'
    signature = subprocess.run([args.java, '-jar', str(build_tools / 'lib/apksigner.jar'),
                                'verify', '--verbose', '--print-certs', str(args.apk)],
                               capture_output=True, text=True, encoding='utf8', errors='replace')
    if signature.returncode:
        raise RuntimeError('APK signature verification failed')
    match = re.search(r'Signer #1 certificate SHA-256 digest:\s*([0-9a-fA-F]+)', signature.stdout)
    if match is None or match.group(1).lower() != args.certificate.lower():
        raise RuntimeError('Signing certificate differs from the expected upgrade certificate')
    zipalign = build_tools / ('zipalign.exe' if os.name == 'nt' else 'zipalign')
    subprocess.run([str(zipalign), '-c', '4', str(args.apk)], check=True)
    with zipfile.ZipFile(args.apk) as archive:
        xml = axml(archive.read('AndroidManifest.xml'))
        xml = xml.replace('<manifest ', '<manifest xmlns:android="http://schemas.android.com/apk/res/android" ', 1)
        manifest = ET.fromstring(xml)
        namespace = '{http://schemas.android.com/apk/res/android}'
        assert manifest.get('package') == 'com.tong.passwordvault'
        assert manifest.get(namespace + 'versionCode') == '13'
        assert manifest.get(namespace + 'versionName') == '4.3.3'
        assert manifest.find('uses-sdk').get(namespace + 'minSdkVersion') == '29'
        assert manifest.find('uses-sdk').get(namespace + 'targetSdkVersion') == '34'
        permissions = [element.get(namespace + 'name') for element in manifest.findall('uses-permission')]
        assert permissions == ['android.permission.USE_BIOMETRIC'], permissions
        application = manifest.find('application')
        assert application.get(namespace + 'allowBackup') == 'false'
        assert application.get(namespace + 'debuggable', 'false') == 'false'
        provider = [element for element in application.findall('provider')
                    if element.get(namespace + 'name', '').endswith('ShareProvider')][0]
        assert provider.get(namespace + 'exported') == 'false'
        assert provider.get(namespace + 'grantUriPermissions') == 'true'
        assert provider.get(namespace + 'authorities') == 'com.tong.passwordvault.shareprovider'
        receiver = [element for element in application.findall('receiver')
                    if element.get(namespace + 'name', '').endswith('ShareChosenReceiver')][0]
        assert receiver.get(namespace + 'exported') == 'false'
        assert not any(name.endswith(('.keystore', '.jks')) for name in archive.namelist())
        assets = ['index.html', 'app.js', 'ui.js', 'style.css', 'sw.js', 'manifest.webmanifest']
        assets += [path.relative_to(args.web_dir).as_posix()
                   for path in (args.web_dir / 'icons').rglob('*') if path.is_file()]
        asset_hashes = {}
        for name in assets:
            payload = archive.read('assets/' + name)
            assert payload == (args.web_dir / name).read_bytes(), 'Packaged web differs: ' + name
            asset_hashes[name] = hashlib.sha256(payload).hexdigest()
    subprocess.run([sys.executable, '-X', 'utf8', str(ANDROID / 'tests/native_regressions.py'),
                    str(args.apk)], check=True)
    report = {'apk': str(args.apk.resolve()), 'bytes': args.apk.stat().st_size,
              'sha256': hashlib.sha256(args.apk.read_bytes()).hexdigest(),
              'package': 'com.tong.passwordvault', 'versionName': '4.3.3', 'versionCode': 13,
              'minSdk': 29, 'targetSdk': 34, 'certificateSha256': match.group(1).lower(),
              'sameCertificateAsOriginal': match.group(1).lower() == ORIGINAL_CERTIFICATE_SHA256,
              'signatureVerified': True, 'zipAligned': True,
              'permissions': permissions, 'debuggable': False, 'allowBackup': False,
              'nativeDexRegressionTests': 11, 'assetBytesMatchCurrentWeb': True,
              'assetSha256': asset_hashes, 'deviceRuntimeTested': False}
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf8')
    print(json.dumps({key: value for key, value in report.items() if key != 'assetSha256'},
                     indent=2, ensure_ascii=False))

if __name__ == '__main__':
    main()

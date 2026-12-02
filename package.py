"""Create an allowlisted server distribution. Never package state or credentials."""
from pathlib import Path
import hashlib, io, sys, tarfile, xml.etree.ElementTree as ET
root = Path(__file__).resolve().parent
version = ET.parse(root / 'Directory.Build.props').findtext('PropertyGroup/Version')
files = {}
names = ['README.md', 'PROTOCOL.md', 'LICENSE', 'TESTING.md', 'RELEASE-NOTES.md', 'Directory.Build.props', 'NuGet.Config', 'install.sh', 'admin.sh', 'build-server.sh', 'test.sh', 'tests/admin-smoke.sh', 'package.py']
for name in names:
    files[name] = (root / name).read_bytes()
for folder in ['src', 'tests']:
    for path in sorted((root / folder).rglob('*')):
        if path.is_file() and not {'bin', 'obj'}.intersection(path.relative_to(root).parts) and path.suffix in {'.cs', '.csproj'}:
            files[path.relative_to(root).as_posix()] = path.read_bytes()
for name in ['SoftBlogChat.Relay.dll', 'SoftBlogChat.Core.dll', 'SoftBlogChat.Relay.deps.json', 'SoftBlogChat.Relay.runtimeconfig.json']:
    files['app/' + name] = (root / 'app' / name).read_bytes()
files['SHA256SUMS'] = ''.join(hashlib.sha256(data).hexdigest() + '  ' + name + '\n' for name, data in sorted(files.items())).encode()
(root / 'SHA256SUMS').write_bytes(files['SHA256SUMS'])
if '--manifest-only' in sys.argv:
    print('SHA256SUMS refreshed')
    raise SystemExit(0)
target = root / 'release' / f'SoftBlogChat-Server-{version}-linux-x64.tar.gz'
target.parent.mkdir(exist_ok=True)
with tarfile.open(target, 'w:gz') as archive:
    for name, data in sorted(files.items()):
        info = tarfile.TarInfo('SoftBlogChatRelay/' + name)
        info.size = len(data)
        info.mode = 0o755 if name.endswith('.sh') else 0o644
        archive.addfile(info, io.BytesIO(data))
checksum = hashlib.sha256(target.read_bytes()).hexdigest()
target.with_name(target.name + '.sha256').write_text(checksum + '  ' + target.name + '\n', encoding='utf-8')
print(target.name, target.stat().st_size, checksum)

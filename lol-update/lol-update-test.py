# Self-check for lol-update.py parsers with small fake feeds (no network). Run: python3 -I lol-update-test.py
import importlib.util, os
spec = importlib.util.spec_from_file_location('u', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lol-update.py'))
u = importlib.util.module_from_spec(spec); spec.loader.exec_module(u)
rows = u.build({
 'LOLBAS': [{'Name': 'Certutil.exe', 'url': 'https://x/certutil', 'Commands': [{'Category': 'Download'}, {'Category': 'Encode'}],
             'Full_Path': [{'Path': 'C:\\Windows\\System32\\certutil.exe'}, {'Path': 'C:\\Windows\\SysWOW64\\certutil.exe'}]},
            {'Name': 'Foo.vbs', 'Full_Path': []}],
 'LOLRMM': [{'Name': 'AnyDesk', 'Category': 'RMM', 'Details': {'PEMetadata': [{'Filename': 'AnyDesk.exe'}], 'InstallationPaths': ['C:\\x\\*.exe']},
             'Artifacts': {'Network': [{'Domains': ['anydesk.com', '*.net.anydesk.com', 'user_managed', 'evil\ncom']}],
                           'Other': [{'Type': 'SHA256', 'Value': 'A' * 64}, {'Type': 'SHA256', 'Value': 'bad'}]}},
            {'Name': 'X', 'Details': {'PEMetadata': {'OriginalFileName': 'x.exe'}}}],
 'HijackLibs': [{'Name': 'version.dll', 'url': 'u', 'VulnerableExecutables': [{'Type': 'Sideloading'}],
                 'ExpectedLocations': ['%SYSTEM32%', '%PROGRAMFILES%\\App\\%VERSION%']}, {'Name': 'noloc.dll'}],
 'LOLFSaaS': [{'name': 'Pastebin', 'category': 'Paste', 'abuse': {'c2': 1, 'exfil': 0, 'payload': 1},
               'domains': ['pastebin.com', '*.pastebin.com', 'www.googleapis.com/youtube/*', '*.mastodon.*']}],
})
keys = {(r[0], r[1]) for r in rows}
assert ('file', 'certutil.exe') in keys and not any(r[1] == 'foo.vbs' for r in rows)
assert [r for r in rows if r[1] == 'certutil.exe'][0][4] == 'Download, Encode'
assert {('file', 'anydesk.exe'), ('file', 'x.exe'), ('domain', 'anydesk.com'), ('domain', '*.anydesk.com'), ('domain', '*.net.anydesk.com'), ('sha256', 'a' * 64)} <= keys
assert not any('user_managed' in r[1] or 'evil' in r[1] or '*' in r[1] and r[0] == 'file' for r in rows)
dll = [r[6] for r in rows if r[0] == 'dll']
assert dll == ['c:/windows/system32', 'c:/program files%/app/%'], dll
assert len([r for r in rows if r[1] == 'certutil.exe']) == 1  # deduped
fs = [r for r in rows if r[2] == 'LOLFSaaS']
assert [r[1] for r in fs] == ['pastebin.com', '*.pastebin.com'] and fs[0][4] == 'Paste (c2, payload)', fs
print('ok')

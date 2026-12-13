#!/usr/bin/python3
"""Build the Splunk lookup lol.csv from LOL project feeds (run weekly, e.g. by the systemd lol-update.timer).

Rows: kind,key,project,name,category,url,expected
  kind=file    key = lowercase executable name (LOLBAS, LOLRMM)
  kind=domain  key = lowercase domain, may start with "*." (LOLRMM, LOLFSaaS; transforms.conf uses WILDCARD(key))
  kind=sha256  key = lowercase SHA256 (LOLRMM)
  kind=dll     key = lowercase DLL name, expected = one allowed folder per row as a like() pattern with "/" (HijackLibs)
Feeds are untrusted: values are only written as CSV cells, never executed.
A feed that fails (offline, blocked, block page, bad JSON, < MIN_ROWS rows) keeps its rows from the old lol.csv;
if every feed fails the file isn't touched. The file is replaced atomically. Exit code 1 if any feed failed.
Usage: lol-update.py [--check]   (--check prints counts + samples and writes nothing)
"""
import csv, json, os, re, sys, tempfile, urllib.request

OUT = os.environ.get('LOL_CSV', '/opt/splunk/etc/apps/sysmon_process_explorer/lookups/lol.csv')  # env LOL_CSV overrides
FEEDS = {
    'LOLBAS': 'https://lolbas-project.github.io/api/lolbas.json',
    'LOLRMM': 'https://lolrmm.io/api/rmm_tools.json',
    'HijackLibs': 'https://hijacklibs.net/api/hijacklibs.json',
    'LOLFSaaS': 'https://lolfsaas.github.io/data.json',  # source: github.com/lolfsaas/lolfsaas.github.io
}
MIN_ROWS = 20  # per project; fewer means the feed is broken or changed format
COLS = ['kind', 'key', 'project', 'name', 'category', 'url', 'expected']
DOMAIN_RE = re.compile(r'^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+$')
SHA_RE = re.compile(r'^[0-9a-f]{64}$')
# HijackLibs folder variables -> like() patterns ("%" = anything). Unknown variables become "%".
VARS = {'%system32%': 'c:/windows/system32', '%syswow64%': 'c:/windows/syswow64', '%windir%': 'c:/windows',
        '%programfiles%': 'c:/program files%', '%programdata%': 'c:/programdata', '%localappdata%': 'c:/users/%/appdata/local',
        '%appdata%': 'c:/users/%/appdata/roaming', '%userprofile%': 'c:/users/%'}


def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'lol-lookup-updater'})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read(50 * 1024 * 1024))


def clean(s):
    return re.sub(r'[\r\n\t]+', ' ', str(s or '')).strip()[:300]


def base(p):
    return re.split(r'[\\/]', str(p or ''))[-1].strip().lower()


def as_list(x):
    return x if isinstance(x, list) else [x] if x else []


def lolbas(data):
    for e in data:
        cats = ', '.join(sorted({clean(c.get('Category')) for c in as_list(e.get('Commands')) if isinstance(c, dict) and c.get('Category')}))
        names = {base(p.get('Path')) for p in as_list(e.get('Full_Path')) if isinstance(p, dict)} | {base(e.get('Name'))}
        for n in names:
            if n.endswith('.exe'):
                yield ['file', n, 'LOLBAS', clean(e.get('Name')), cats, clean(e.get('url')), '']


def lolrmm(data):
    for e in data:
        name, cat, url = clean(e.get('Name')), clean(e.get('Category')), 'https://lolrmm.io/'
        d = e.get('Details') or {}
        files = set()
        for pe in as_list(d.get('PEMetadata')):
            if isinstance(pe, dict):
                files |= {base(pe.get('Filename')), base(pe.get('OriginalFileName'))}
        files |= {base(p) for p in as_list(d.get('InstallationPaths'))}
        for f in files:
            if f.endswith('.exe') and '*' not in f:
                yield ['file', f, 'LOLRMM', name, cat, url, '']
        a = e.get('Artifacts') or {}
        for net in as_list(a.get('Network')):
            for dom in as_list(net.get('Domains') if isinstance(net, dict) else None):
                dom = str(dom).strip().lower()
                if DOMAIN_RE.match(dom):
                    yield ['domain', dom, 'LOLRMM', name, cat, url, '']
                    if not dom.startswith('*.'):
                        yield ['domain', '*.' + dom, 'LOLRMM', name, cat, url, '']
        for o in as_list(a.get('Other')):
            if isinstance(o, dict) and str(o.get('Type')).upper() == 'SHA256' and SHA_RE.match(str(o.get('Value', '')).lower()):
                yield ['sha256', str(o['Value']).lower(), 'LOLRMM', name, cat, url, '']


def folder_pattern(loc):
    p = str(loc).strip().lower().replace('\\', '/').rstrip('/')
    for k, v in VARS.items():
        p = p.replace(k, v)
    return re.sub(r'%[a-z0-9_()]+%', '%', p)


def hijacklibs(data):
    for e in data:
        dll = base(e.get('Name'))
        if not dll.endswith('.dll'):
            continue
        cats = ', '.join(sorted({clean(v.get('Type')) for v in as_list(e.get('VulnerableExecutables')) if isinstance(v, dict) and v.get('Type')}))
        for loc in as_list(e.get('ExpectedLocations')):  # no expected folders -> can't judge a path, skip
            yield ['dll', dll, 'HijackLibs', clean(e.get('Name')), cats, clean(e.get('url')), folder_pattern(loc)]


def lolfsaas(data):
    for e in data:
        abuse = ', '.join(sorted(k for k, v in (e.get('abuse') or {}).items() if v))
        cat = clean(e.get('category')) + (' (' + abuse + ')' if abuse else '')
        for dom in as_list(e.get('domains')):
            dom = str(dom).strip().lower()
            if DOMAIN_RE.match(dom):  # skips "host/path" API entries and "*.mastodon.*" style patterns
                yield ['domain', dom, 'LOLFSaaS', clean(e.get('name')), cat, 'https://lolfsaas.github.io/', '']


PARSERS = {'LOLBAS': lolbas, 'LOLRMM': lolrmm, 'HijackLibs': hijacklibs, 'LOLFSaaS': lolfsaas}


def build(feeds):
    rows, seen = [], set()
    for proj, data in feeds.items():
        for r in PARSERS[proj](data):
            k = (r[0], r[1], r[2], r[3], r[6])
            if r[1] and k not in seen:
                seen.add(k); rows.append(r)
    return rows


def old_rows(path):
    try:
        with open(path, newline='') as f:
            r = csv.reader(f); next(r, None)
            return [row for row in r if len(row) == len(COLS)]
    except OSError:
        return []


def main():
    check = '--check' in sys.argv
    old, rows, failed = old_rows(OUT), [], []
    for proj, url in FEEDS.items():
        try:
            new = build({proj: fetch(url)})
            if len(new) < MIN_ROWS:
                raise ValueError('only %d rows (format change or block page?)' % len(new))
        except Exception as ex:  # offline, DNS, blocked, HTML block page, bad JSON, format change
            new = [r for r in old if r[2] == proj]
            print('%s: FAILED (%s), keeping its %d old rows' % (proj, ex, len(new)), file=sys.stderr)
            failed.append(proj)
        rows += new
    counts = {}
    for r in rows:
        counts[(r[2], r[0])] = counts.get((r[2], r[0]), 0) + 1
    for k in sorted(counts):
        print('%-10s %-6s %d' % (k[0], k[1], counts[k]))
    if len(failed) == len(FEEDS) or not rows:
        sys.exit('every feed failed (no internet?), lol.csv not touched')
    if check:
        for r in rows[:3] + rows[-3:]:
            print(r)
        sys.exit(1 if failed else 0)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(OUT), suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', newline='') as f:
            w = csv.writer(f); w.writerow(COLS); w.writerows(rows)
        os.chmod(tmp, 0o644)
        st = os.stat(os.path.dirname(OUT))
        os.chown(tmp, st.st_uid, st.st_gid)  # same owner as the lookups folder (splunk)
        os.replace(tmp, OUT)  # atomic: Splunk sees the old file or the new one, never a half-written one
    except BaseException:
        os.unlink(tmp)
        raise
    print('wrote %d rows to %s' % (len(rows), OUT))
    if failed:
        sys.exit('updated, but these feeds failed and kept old rows: ' + ', '.join(failed))  # unit shows failed


if __name__ == '__main__':
    main()

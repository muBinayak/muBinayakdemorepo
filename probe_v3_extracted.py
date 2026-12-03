import glob
import ipaddress
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

# Every candidate is probed, concurrently so that several dead hosts do not add up. Past
# MAX_REPOS the rest cannot be checked; that is reported and handled like any other case
# that cannot be redirected, it is never dropped silently.
MAX_REPOS = 100
PROBE_WORKERS = 16
URL_RE = re.compile(r'https?://[A-Za-z0-9._~:/@%+\[\]-]+')
HOST_RE = re.compile(r'[a-z0-9]([a-z0-9.-]*[a-z0-9])?')

# Repositories that published dependency POMs declare, so no pom.xml here lists them.
KNOWN_TRANSITIVE = [
    'https://repo.sovrin.org/repository/maven-public/',  # ld-signatures-java, key-formats-java
]
# Trivy resolves from Maven Central whether or not a pom declares it. Probing it also lets
# the same-host check below notice a pom that declares another port of the same host.
DEFAULT_REPOS = ['https://repo.maven.apache.org/maven2/']


def local(tag):
    return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else ''


def usable(url):
    # URLs come from the repository's files or from a caller input, so they are matched
    # against a strict pattern, URLs with credentials are skipped, and they are only ever
    # passed to curl as an argument, never to a shell.
    if not URL_RE.fullmatch(url):
        return False
    try:
        return '@' not in urlsplit(url).netloc
    except ValueError:  # for example an unbalanced [ in an IPv6 literal
        return False


# Trivy reads only a pom's direct <repositories> (its parser maps `repositories>repository`).
# <pluginRepositories>, repositories inside <profiles> and <distributionManagement>
# (publishing) are never used to resolve dependencies, so they are not probed.
declared = set()
for path in glob.glob('**/pom.xml', recursive=True):
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        continue
    for group in root:
        if local(group.tag) != 'repositories':
            continue
        for repo in group:
            for child in repo:
                if local(child.tag) == 'url' and child.text and usable(child.text.strip()):
                    declared.add(child.text.strip())

extra = set(u for u in KNOWN_TRANSITIVE + DEFAULT_REPOS if usable(u))
for line in os.environ.get('EXTRA_REPOS', '').splitlines():
    line = line.strip()
    if line and not line.startswith('#') and usable(line):
        extra.add(line)

# Only a repository that never answers is a problem. One that fails fast (name does not
# resolve, connection refused, TLS or HTTP error) is skipped by Trivy within seconds, so
# it keeps the full scan; curl exits 28 only when the request times out. Redirects are
# followed (as Trivy's HTTP client does), so a repository that redirects to a host that
# never answers is caught too.
CURL_TIMEOUT = 28


def answers(url):
    rc = subprocess.run(
        ['curl', '-sS', '--globoff', '-o', '/dev/null', '--head', '--connect-timeout', '5',
         '--max-time', '10', '--location', '--max-redirs', '3',
         '--proto', '=http,https', '--proto-redir', '=http,https', url],
        stderr=subprocess.DEVNULL,
    ).returncode
    return rc != CURL_TIMEOUT


ordered = sorted(declared | extra)
candidates = ordered[:MAX_REPOS]
with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
    replies = list(pool.map(answers, candidates))
hung = [u for u, ok in zip(candidates, replies) if not ok]
print(f'Checked {len(candidates)} Maven repositories '
      f'({len(declared)} declared in pom.xml files, {len(extra)} known or requested); '
      f'{len(hung)} did not answer.')

# Redirecting a host name affects every repository on it, so a name is only redirected
# when none of the repositories on it answered.
answered = {}
for url, ok in zip(candidates, replies):
    answered.setdefault(urlsplit(url).hostname or '', []).append(ok)

# Every reason the scan cannot keep full remote resolution is kept, so none is lost.
names, reasons = set(), []


def note(reason):
    if reason not in reasons:
        reasons.append(reason)


if len(ordered) > MAX_REPOS:
    note(f'{len(ordered)} Maven repositories were found and only the first '
         f'{MAX_REPOS} could be checked')
for url in hung:
    host = urlsplit(url).hostname or ''
    try:
        ipaddress.ip_address(host)
        note(f'{host} is an IP address')
    except ValueError:
        if not HOST_RE.fullmatch(host):
            note('a host name could not be redirected')
        elif any(answered[host]):
            note(f'{host} has a repository that does not answer and another that does')
        else:
            names.add(host)

if names:
    entries = ''.join(f'127.0.0.1 {h}\n::1 {h}\n' for h in sorted(names))
    try:
        subprocess.run(['sudo', 'tee', '-a', '/etc/hosts'], input=entries.encode(),
                       stdout=subprocess.DEVNULL, check=True)
    except (subprocess.CalledProcessError, OSError):
        note('the runner would not let /etc/hosts be changed')
    else:
        # Confirm the redirect took effect: the same probe must now fail fast.
        still = [u for u in hung if (urlsplit(u).hostname or '') in names and not answers(u)]
        if still:
            note('the redirect did not take effect')
        else:
            rest = '' if reasons else ' Every other repository is still used.'
            print(f'::warning title=Trivy: Maven repository did not answer::'
                  f'{", ".join(sorted(names))} did not answer, so it is skipped for this scan '
                  f'(pointed at 127.0.0.1).{rest}')

if reasons:
    with open(os.environ['GITHUB_ENV'], 'a') as env:
        env.write('TRIVY_OFFLINE_SCAN=true\n')
    print(f'::warning title=Trivy: scanning without remote Maven resolution::{"; ".join(reasons)}. '
          'Dependencies that pin a version are still reported, but versions inherited from a '
          'remote parent/BOM and transitive dependencies are not.')
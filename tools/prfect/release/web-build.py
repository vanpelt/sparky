"""Prepare the static web bundle and compare it with a deployed origin."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

WEB = Path(__file__).resolve().parents[1] / "web"
ORIGIN = "https://prfect.cvp.sh"
BUILD_MARKER = "<!-- release build -->"
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
# Cloudflare in front of prfect.cvp.sh refuses Python's default "Python-urllib"
# user agent with a 403, so the check names itself.
USER_AGENT = "prfect-web-build-check (+https://github.com/vanpelt/sparky)"
# The manifest itself, served next to the files it lists so /build.html can
# check them in the browser. It can't list its own hash; `check` compares it
# byte for byte with the signed copy instead.
SERVED_MANIFEST = "build.json"
WEB_PATH = re.compile(r"(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+")


def commit_time(commit):
    """The commit's time, in UTC. Not the time of the build: the deploy and
    publish jobs each run prepare, and they must produce identical bytes."""
    out = subprocess.run(["git", "show", "-s", "--format=%ct", commit], check=True,
                         capture_output=True, text=True, cwd=WEB).stdout
    return datetime.fromtimestamp(int(out.strip()), timezone.utc)


def prepare(commit, output):
    if not SHA.fullmatch(commit):
        raise ValueError("expected a full Git commit SHA")
    when = commit_time(commit)
    iso = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    index = WEB / "index.html"
    html = index.read_text(encoding="utf-8")
    # The page shows the UTC time until app.js puts it in the reader's own zone.
    link = (f' <a class="build" href="/build.html" title="Build {commit[:12]}: check every file this page loaded">'
            f'Signed build · <time datetime="{iso}">{when.strftime("%b %-d, %Y, %H:%M")} UTC</time></a>.')
    if link not in html:
        if html.count(BUILD_MARKER) != 1:
            raise ValueError("index.html must contain exactly one release build marker")
        index.write_text(html.replace(BUILD_MARKER, link), encoding="utf-8")
    files = {}
    for path in sorted(WEB.rglob("*")):
        if not path.is_file():
            continue
        name = path.relative_to(WEB).as_posix()
        if name == SERVED_MANIFEST:
            continue
        if path.is_symlink() or not WEB_PATH.fullmatch(name):
            raise ValueError(f"unexpected web asset path: {name}")
        files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = {"schema": 1, "commit": commit, "committed": iso, "files": files}
    data = json.dumps(manifest, indent=2) + "\n"
    output.write_text(data, encoding="utf-8")
    (WEB / SERVED_MANIFEST).write_text(data, encoding="utf-8")


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check(manifest_path, commit):
    signed = manifest_path.read_bytes()
    manifest = json.loads(signed)
    if manifest["schema"] != 1 or manifest["commit"] != commit or not SHA.fullmatch(commit):
        raise ValueError("unexpected web manifest schema or commit")
    files = manifest["files"]
    if not {"index.html", "app.js", "how.html"} <= files.keys():
        raise ValueError("manifest is missing required web assets")
    opener = build_opener(NoRedirects)
    failures = []
    for name, expected in files.items():
        if not WEB_PATH.fullmatch(name) or not DIGEST.fullmatch(expected):
            raise ValueError(f"invalid web manifest entry: {name}")
        path = "/" if name == "index.html" else "/" + quote(name)
        request = Request(ORIGIN + path, headers={"Cache-Control": "no-cache", "Accept-Encoding": "identity", "User-Agent": USER_AGENT})
        try:
            with opener.open(request, timeout=10) as response:
                digest = hashlib.sha256()
                for chunk in iter(lambda: response.read(64 * 1024), b""):
                    digest.update(chunk)
                actual = digest.hexdigest()
            if actual != expected:
                failures.append(f"{path}: hash mismatch (received {actual})")
        except (URLError, OSError) as exc:
            failures.append(f"{path}: {exc}")
    # The copy /build.html checks against must be the signed one, exactly.
    request = Request(f"{ORIGIN}/{SERVED_MANIFEST}", headers={"Cache-Control": "no-cache", "Accept-Encoding": "identity", "User-Agent": USER_AGENT})
    try:
        with opener.open(request, timeout=10) as response:
            if response.read() != signed:
                failures.append(f"/{SERVED_MANIFEST}: differs from the signed manifest")
    except (URLError, OSError) as exc:
        failures.append(f"/{SERVED_MANIFEST}: {exc}")
    if failures:
        raise ValueError("\n".join(failures))
    print(f"{len(files)} deployed web assets match {commit}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "check"])
    parser.add_argument("commit")
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args.commit, args.manifest)
        else:
            check(args.manifest, args.commit)
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Web build: {exc}")


if __name__ == "__main__":
    main()

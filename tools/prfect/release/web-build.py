"""Prepare the static web bundle and compare it with a deployed origin."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

WEB = Path(__file__).resolve().parents[1] / "web"
ORIGIN = "https://prfect.cvp.sh"
RELEASES = "https://github.com/vanpelt/sparky/releases/download/prfect-web-builds/"
BUILD_MARKER = "<!-- release build -->"
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
# Cloudflare in front of prfect.cvp.sh refuses Python's default "Python-urllib"
# user agent with a 403, so the check names itself.
USER_AGENT = "prfect-web-build-check (+https://github.com/vanpelt/sparky)"
WEB_PATH = re.compile(r"(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+")


def prepare(commit, output):
    if not SHA.fullmatch(commit):
        raise ValueError("expected a full Git commit SHA")
    index = WEB / "index.html"
    html = index.read_text(encoding="utf-8")
    link = f' <a href="{RELEASES}prfect-web-{commit}.json">Build {commit[:12]}</a>.'
    if link not in html:
        if html.count(BUILD_MARKER) != 1:
            raise ValueError("index.html must contain exactly one release build marker")
        index.write_text(html.replace(BUILD_MARKER, link), encoding="utf-8")
    files = {}
    for path in sorted(WEB.rglob("*")):
        if not path.is_file():
            continue
        name = path.relative_to(WEB).as_posix()
        if path.is_symlink() or not WEB_PATH.fullmatch(name):
            raise ValueError(f"unexpected web asset path: {name}")
        files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = {"schema": 1, "commit": commit, "files": files}
    output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check(manifest_path, commit):
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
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
    except (KeyError, TypeError, ValueError, OSError) as exc:
        sys.exit(f"Web build: {exc}")


if __name__ == "__main__":
    main()

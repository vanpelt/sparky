#!/bin/sh
# Install the prfect CLI from its GitHub Releases.
#
#   curl -fsSL https://prfect.cvp.sh/install | sh
#
# Environment:
#   PRFECT_VERSION       a version to install (default: the latest release)
#   PRFECT_INSTALL_DIR   where to put it (default: ~/.local/bin)
#
# What it checks:
#   - the archive's SHA-256 against the release's SHA256SUMS (catches a
#     corrupt or truncated download);
#   - its build provenance, when the GitHub CLI (gh) is installed and signed
#     in: a Sigstore-signed attestation that the release workflow built these
#     exact bytes from this tag (releases from 0.2.0 on);
#   - on macOS, that both binaries carry a valid Developer ID signature from
#     team QCUUU7QVF7 (Dolores Labs) and pass Gatekeeper's notarization check.
#   SHA256SUMS sits next to the archive, so on its own it proves nothing about
#   who built it; the last two checks do.
#
# prfect is an experimental prototype that hasn't been reviewed by an
# independent third party. Use it at your own risk.
# Source: https://github.com/vanpelt/sparky/tree/main/tools/prfect

# Everything runs inside main, so a download cut off halfway runs nothing.
main() {
	set -eu
	repo=vanpelt/sparky
	team=QCUUU7QVF7

	need curl
	need tar
	case "$(uname -s)" in
	Darwin) os=macos ;;
	Linux) os=linux ;;
	*) die "prfect has builds for macOS and Linux, not $(uname -s)" ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) die "no build for $(uname -m)" ;;
	esac

	version=${PRFECT_VERSION:-}
	version=${version#v}
	if [ -z "$version" ]; then
		say "finding the latest release…"
		# The repository has other tools' releases too, so pick the newest
		# prfect one, skipping pre-releases such as 1.2.0-rc1.
		version=$(curl -fsSL "https://api.github.com/repos/$repo/releases?per_page=50" |
			grep -o '"tag_name": *"prfect-v[0-9]*\.[0-9]*\.[0-9]*"' |
			head -n 1 | sed 's/.*"prfect-v\(.*\)"/\1/') ||
			true
		[ -n "$version" ] || die "couldn't find a prfect release (GitHub API rate limit? try PRFECT_VERSION=x.y.z)"
	fi

	if [ "$os" = macos ]; then
		asset="prfect-$version-macos-universal.zip"
		need ditto
	else
		asset="prfect-$version-linux-$arch.tar.gz"
	fi
	base="https://github.com/$repo/releases/download/prfect-v$version"

	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT INT TERM
	say "downloading prfect $version ($asset)…"
	curl -fsSL -o "$tmp/$asset" "$base/$asset" || die "download failed: $base/$asset"
	curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" || die "couldn't download SHA256SUMS"

	want=$(awk -v f="$asset" '$2 == f || $2 == "*"f { print $1 }' "$tmp/SHA256SUMS")
	[ -n "$want" ] || die "$asset isn't listed in SHA256SUMS"
	got=$(sha256 "$tmp/$asset")
	[ "$got" = "$want" ] || die "checksum mismatch for $asset (got $got, want $want)"
	say "checksum ok"
	provenance "$tmp/$asset"

	mkdir "$tmp/x"
	if [ "$os" = macos ]; then
		ditto -x -k "$tmp/$asset" "$tmp/x"
		files="prfect prfect-se"
		for f in $files; do verify_mac "$tmp/x/$f"; done
		say "signature ok: Developer ID, team $team, notarized"
	else
		tar -xzf "$tmp/$asset" -C "$tmp/x"
		files="prfect"
	fi
	PRFECT_NO_UPDATE_CHECK=1 "$tmp/x/prfect" version >/dev/null 2>&1 || die "the downloaded prfect doesn't run on this machine"

	dir=${PRFECT_INSTALL_DIR:-$HOME/.local/bin}
	mkdir -p "$dir" 2>/dev/null || die "can't create $dir (set PRFECT_INSTALL_DIR)"
	[ -w "$dir" ] || die "can't write to $dir (set PRFECT_INSTALL_DIR, or run with sudo)"
	for f in $files; do
		# Copy next to the target, then rename: atomic, and safe while an
		# older prfect is running.
		cp "$tmp/x/$f" "$dir/.$f.new"
		chmod 755 "$dir/.$f.new"
		mv -f "$dir/.$f.new" "$dir/$f"
	done
	say "installed prfect $version to $dir/prfect"

	case ":$PATH:" in
	*":$dir:"*) ;;
	*)
		say ""
		say "$dir isn't on your PATH. Add it, for example:"
		say "  echo 'export PATH=\"$dir:\$PATH\"' >> ~/.$(basename "${SHELL:-sh}")rc"
		;;
	esac
	say ""
	say "Next: prfect login. Later, prfect upgrade keeps it current."
}

verify_mac() {
	codesign --verify --strict "$1" 2>/dev/null || die "$(basename "$1"): invalid code signature"
	codesign -dv "$1" 2>&1 | grep -qx "TeamIdentifier=$team" ||
		die "$(basename "$1"): not signed by team $team"
	# Notarization: Gatekeeper evaluates bare executables as "install".
	if ! spctl --assess --type install "$1" 2>/dev/null; then
		if spctl --status 2>/dev/null | grep -q disabled; then
			say "warning: Gatekeeper is disabled, so notarization wasn't checked"
		else
			die "$(basename "$1"): Gatekeeper rejected it (not notarized?)"
		fi
	fi
}

# provenance checks the archive's build attestation with gh, if it can.
provenance() {
	workflow="$repo/.github/workflows/prfect-release.yml"
	if ver_lt "$version" 0.2.0; then
		return # released before attestations
	fi
	if ! command -v gh >/dev/null 2>&1 || ! gh auth status >/dev/null 2>&1; then
		say "provenance not checked (needs gh, signed in). To check it yourself:"
		say "  gh attestation verify $(basename "$1") --repo $repo --signer-workflow $workflow"
		return
	fi
	gh attestation verify "$1" --repo "$repo" --signer-workflow "$workflow" \
		--source-ref "refs/tags/prfect-v$version" --deny-self-hosted-runners >/dev/null 2>&1 ||
		die "build provenance check failed: $(basename "$1") wasn't built by $workflow at prfect-v$version"
	say "provenance ok: built by prfect-release.yml at prfect-v$version"
}

# ver_lt A B: is version A older than B?
ver_lt() {
	awk -v a="$1" -v b="$2" 'BEGIN {
		split(a, x, "."); split(b, y, ".")
		for (i = 1; i <= 3; i++) { if (x[i] + 0 != y[i] + 0) exit !(x[i] + 0 < y[i] + 0) }
		exit 1
	}'
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{ print $1 }'
	else
		shasum -a 256 "$1" | awk '{ print $1 }'
	fi
}

need() { command -v "$1" >/dev/null 2>&1 || die "this installer needs $1"; }
say() { printf '%s\n' "$*" >&2; }
die() {
	say "prfect install: $*"
	exit 1
}

main "$@"

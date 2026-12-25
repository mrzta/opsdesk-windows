#!/bin/sh
# hand-over.sh vX.Y.Z: put the installer of a finished release where everyone can read it: Gitea's package
# opsdesk-windows. GitHub's job "downloads" in mrzta/opsdesk makes the release opsdesk-windows-vX.Y.Z from it.
# Needs SERVER_URL, REPO, OWNER and TOKEN (the job's own, with packages: write).
set -eu
tag=$1
version=${tag#v}
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "not a finished version: $tag"; exit 0; }
setup="OpsDesk-$tag-win-x64-setup.exe"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
umask 077
printf 'header = "Authorization: token %s"\n' "$TOKEN" > "$work/auth" # never on a command line
call() { curl -fsS --retry 3 -K "$work/auth" "$@"; }
mkdir "$work/out"
for name in "$setup" SHA256SUMS.txt; do
  call -L -o "$work/$name" "$SERVER_URL/$REPO/releases/download/$tag/$name"
done
(cd "$work" && grep "  $setup\$" SHA256SUMS.txt > out/SHA256SUMS.txt && sha256sum --strict -c out/SHA256SUMS.txt)
mv "$work/$setup" "$work/out/"
awk -v head="### What's new ($tag)" '{ sub(/\r$/, "") } /^### / { on = ($0 == head) } on' RELEASE_NOTES.md > "$work/out/NOTES.md"
echo "$version" > "$work/VERSION"
base="$SERVER_URL/api/packages/$OWNER/generic/opsdesk-windows"
put() { # a second run of the same version replaces its files
  curl -sS -o /dev/null -K "$work/auth" -X DELETE "$2" || true
  call -o /dev/null -T "$1" "$2"
}
for file in "$setup" SHA256SUMS.txt NOTES.md; do put "$work/out/$file" "$base/$version/$file"; done
put "$work/VERSION" "$base/latest/VERSION" # last: only a complete version is ever announced
echo "handed over $setup"

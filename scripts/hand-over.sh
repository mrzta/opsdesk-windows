#!/bin/sh
# hand-over.sh vX.Y.Z: put the installer of a finished release where everyone can read it:
# https://opsdesk.tools/files/opsdesk-windows/, which the website's machine fetches from the volume filled here.
# GitHub's job "downloads" in mrzta/opsdesk makes the release opsdesk-windows-vX.Y.Z from it.
# Needs docker, SERVER_URL, REPO and TOKEN (the job's own).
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
chmod 644 "$work"/out/*
# VERSION comes last: only a complete version is ever announced. The newest three stay.
# shellcheck disable=SC2016
tar -c -C "$work/out" . | docker run --rm -i --network none -e version="$version" -v opsdesk-files:/files alpine sh -euc '
  cd /files; mkdir -p opsdesk-windows/latest; chmod 755 opsdesk-windows opsdesk-windows/latest; cd opsdesk-windows
  rm -rf new; mkdir -m 755 new; tar -x -C new; chmod 755 new; rm -rf "./$version"; mv new "$version"
  echo "$version" > latest/VERSION.new; mv latest/VERSION.new latest/VERSION
  ls | grep -E "^[0-9]+[.][0-9]+[.][0-9]+$" | sort -t. -k1,1nr -k2,2nr -k3,3nr | tail -n +4 | while read -r old; do rm -rf "./$old"; done'
echo "handed over $setup"

#!/usr/bin/env bash
# Checks the two container images after a build: they start as their non-root user, the
# server has the web UI embedded, the license files are complete, and that user can read
# them. CI and `task security:images` run it.
#
#   bash scripts/check-images.sh triagex:ci triagexctl:ci
#
# Needs: bash, docker, tar. It writes only to a temporary directory.
set -euo pipefail

server=${1:?usage: check-images.sh SERVER_IMAGE CLIENT_IMAGE}
client=${2:?usage: check-images.sh SERVER_IMAGE CLIENT_IMAGE}

tmp=$(mktemp -d)
container=
cleanup() {
  [ -z "$container" ] || docker rm "$container" >/dev/null
  rm -rf "$tmp"
}
trap cleanup EXIT

failed=0
fail() {
  echo "check-images: $*" >&2
  failed=1
}

# unpack IMAGE: exports the image's files to $tmp/image.tar and lists them, one
# "MODE OWNER PATH" per line, in $tmp/list. The archive keeps the modes of the image, so
# nothing is unpacked with the rights of the caller.
unpack() {
  container=$(docker create "$1")
  docker export "$container" -o "$tmp/image.tar"
  docker rm "$container" >/dev/null
  container=
  tar --numeric-owner -tvf "$tmp/image.tar" | awk '{ print $1, $2, $6 }' >"$tmp/list"
}

# mode IMAGE PATH MODE OWNER: a directory's PATH ends with a slash.
mode() {
  grep -qxF -- "$3 $4 $2" "$tmp/list" ||
    fail "$1: /$2 must be $3 $4, but is: $(awk -v p="$2" '$3 == p' "$tmp/list" | grep . || echo missing)"
}

# contains IMAGE PATH PATTERN
contains() {
  tar -xOf "$tmp/image.tar" "$2" >"$tmp/file"
  grep -q -- "$3" "$tmp/file" || fail "$1: /$2 does not contain: $3"
}

# common IMAGE NAME: what both images have in common.
common() {
  [ "$(docker image inspect -f '{{.Config.User}}' "$1")" = nonroot:nonroot ] || fail "$1 does not run as nonroot"
  docker run --rm "$1" version || fail "$1 does not start"
  unpack "$1"
  mode "$1" "usr/local/bin/$2" -rwxr-xr-x 0/0
  mode "$1" "usr/share/doc/$2/" drwxr-xr-x 0/0
  mode "$1" "usr/share/doc/$2/LICENSE" -rw-r--r-- 0/0
  mode "$1" "usr/share/doc/$2/THIRD_PARTY_LICENSES" -rw-r--r-- 0/0
}

common "$server" triagex
for dir in triagex triagex-audit triagex-secrets; do
  mode "$server" "var/lib/$dir/" drwx------ 65532/65532
done
contains "$server" usr/local/bin/triagex 'id="root"'
contains "$server" usr/share/doc/triagex/LICENSE 'GNU AFFERO GENERAL PUBLIC LICENSE'
contains "$server" usr/share/doc/triagex/THIRD_PARTY_LICENSES '^  react '
contains "$server" usr/share/doc/triagex/THIRD_PARTY_LICENSES '^  github.com/go-sql-driver/mysql '

common "$client" triagexctl
contains "$client" usr/share/doc/triagexctl/LICENSE 'Apache License'
contains "$client" usr/share/doc/triagexctl/THIRD_PARTY_LICENSES '^  github.com/spf13/cobra '
# The client image has a shell, so its user can try it.
docker run --rm --entrypoint /busybox/sh "$client" -c 'cat /usr/share/doc/triagexctl/* >/dev/null' ||
  fail "$client: its user cannot read the license files"

[ "$failed" = 0 ] && echo "check-images: $server and $client are in order"
exit "$failed"

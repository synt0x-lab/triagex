#!/usr/bin/env bash
# Builds the binary archives of a release into $OUT:
#
#   triagex_<version>_linux_{amd64,arm64}.tar.gz                    server (AGPL-3.0-only)
#   triagexctl_<version>_{linux,darwin}_{amd64,arm64}.tar.gz        CI client (Apache-2.0)
#   triagexctl_<version>_windows_{amd64,arm64}.zip
#
# Each archive holds the binary, its LICENSE, THIRD_PARTY_LICENSES for its platform
# (scripts/licenses) and README.md; the server archives also hold triagex.example.yaml, so
# that the documented settings match the version. The build embeds the commit time, not
# the build time, and the archives use fixed owners, modes, order and timestamps, so that
# two builds of a commit should produce the same bytes.
#
# Requires: Go, the web UI built into web/dist (npm run build, which also writes
# web/build/bundled-packages.json), tar, gzip, zip.
#
#   VERSION=0.1.0 TAG=v0.1.0 COMMIT=<sha> DATE=<RFC 3339 UTC> EPOCH=<unix> OUT=dist \
#     scripts/release/binaries.sh
set -euo pipefail

: "${VERSION:?}" "${TAG:?}" "${COMMIT:?}" "${DATE:?}" "${EPOCH:?}" "${OUT:?}"

module=github.com/synt0x-lab/triagex
ldflags="-s -w -X ${module}/internal/buildinfo.version=${TAG} -X ${module}/internal/buildinfo.commit=${COMMIT} -X ${module}/internal/buildinfo.date=${DATE}"

test -f web/dist/index.html || { echo "web/dist is not built (npm run build in web/)" >&2; exit 1; }
test -s web/build/bundled-packages.json || { echo "web/build/bundled-packages.json is missing" >&2; exit 1; }

mkdir -p "$OUT"
out=$(cd "$OUT" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Builds the tool once for the build platform, instead of `go run` per archive.
go build -o "$work/licenses" ./scripts/licenses

package() {
	local name=$1 goos=$2 goarch=$3 license=$4
	local base="${name}_${VERSION}_${goos}_${goarch}"
	local dir="$work/$base" exe=$name
	[ "$goos" = windows ] && exe="$name.exe"
	mkdir -p "$dir"

	GOOS=$goos GOARCH=$goarch CGO_ENABLED=0 \
		go build -trimpath -ldflags "$ldflags" -o "$dir/$exe" "./cmd/$name"

	local npm=()
	if [ "$name" = triagex ]; then
		npm=(-npm web/build/bundled-packages.json)
		cp triagex.example.yaml "$dir/triagex.example.yaml"
	fi
	"$work/licenses" -title "$name $TAG" -targets "$goos/$goarch" "${npm[@]}" \
		-o "$dir/THIRD_PARTY_LICENSES" "./cmd/$name"
	cp "$license" "$dir/LICENSE"
	cp README.md "$dir/README.md"

	# The modes are fixed, so that they do not depend on the umask of the caller.
	chmod 0644 "$dir"/*
	chmod 0755 "$dir" "$dir/$exe"
	find "$dir" -exec touch -h -d "@$EPOCH" {} +

	if [ "$goos" = windows ]; then
		(cd "$work" && find "$base" -print | LC_ALL=C sort | TZ=UTC zip -X -q "$out/$base.zip" -@)
	else
		tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" \
			-C "$work" -cf - "$base" | gzip -n -9 >"$out/$base.tar.gz"
	fi
	echo "built $base"
}

for goarch in amd64 arm64; do
	package triagex linux "$goarch" LICENSE
done
for goos in linux darwin windows; do
	for goarch in amd64 arm64; do
		package triagexctl "$goos" "$goarch" cmd/triagexctl/LICENSE
	done
done

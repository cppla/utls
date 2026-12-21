#!/bin/sh
# Test this checkout in a consumer's module graph without editing its release pins.
set -eu
unset CDPATH
export GOWORK=off
if [ "$#" -lt 1 ]; then
    echo "usage: $0 <consumer module directory> [go test flags and packages]" >&2
    exit 2
fi
utls=$(cd "$(dirname "$0")/.." && pwd -P)
cd "$1"
shift
go=${GO:-go}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/utls-consumer.XXXXXXXX")
trap 'rm -f "$tmp/check.mod" "$tmp/check.sum" && rmdir "$tmp"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
cp go.mod "$tmp/check.mod"
if [ -f go.sum ]; then cp go.sum "$tmp/check.sum"; fi
mod=github.com/refraction-networking/utls
"$go" mod edit -modfile="$tmp/check.mod" -replace="$mod=$utls"
selected=$("$go" list -mod=readonly -modfile="$tmp/check.mod" -m -f '{{.Dir}}' "$mod")
if [ "$selected" != "$utls" ]; then
    echo "expected $utls, got $selected" >&2
    exit 1
fi
"$go" test -mod=readonly -modfile="$tmp/check.mod" "$@"

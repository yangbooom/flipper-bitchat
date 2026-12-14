#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
libs=()
if [[ $(uname) != Darwin ]]; then libs+=(-lcrypto); fi
test_host() {
    local name=$1
    shift
    "${CC:-cc}" -std=gnu11 -O2 -I app -I tools "$@" "tools/${name}_test.c" ${libs[@]+"${libs[@]}"} -o "$dir/$name"
    "$dir/$name"
}
proto=(app/proto.c app/lib/monocypher/*.c app/lib/uzlib/*.c)
test_host adv
test_host proto "${proto[@]}"
test_host noise app/noise.c app/lib/monocypher/monocypher.c
test_host dm app/dm.c app/session.c app/noise.c "${proto[@]}"

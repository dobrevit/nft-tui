#!/usr/bin/env bash
# Runs the integration tests, split over a few network namespaces that
# exist only for them: they replace the whole ruleset, drop traffic, and
# must not see what other programs do to the firewall meanwhile.
#
# usage: scripts/integration.sh TEST-BINARY
#   go test -tags=integration -c -o nft-integration ./internal/nft
#
# Works as root, or without privileges where user namespaces are allowed.
set -euo pipefail

bin=$(realpath "$1")
parts=4
cd "$(dirname "$0")/../internal/nft"

flags=-n
[ "$(id -u)" -eq 0 ] || flags=-rn

# Even to list its tests, the binary has to be outside the host's namespace.
mapfile -t tests < <(unshare "$flags" "$bin" -test.list Integration | grep '^Test')
[ "${#tests[@]}" -gt 0 ] || { echo "no integration tests in $bin" >&2; exit 1; }

logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT

pids=()
for ((p = 0; p < parts; p++)); do
	names=()
	for ((i = p; i < ${#tests[@]}; i += parts)); do names+=("${tests[i]}"); done
	[ "${#names[@]}" -gt 0 ] || continue
	pattern="^($(IFS='|'; echo "${names[*]}"))\$"
	# shellcheck disable=SC2016 # expanded by the inner shell
	unshare "$flags" sh -c 'ip link set lo up && exec "$@"' sh \
		"$bin" -test.v -test.run="$pattern" -test.timeout=120s >"$logs/$p" 2>&1 &
	pids+=($!)
done

failed=0
for p in "${!pids[@]}"; do
	if ! wait "${pids[p]}"; then
		failed=1
		echo "=== part $p failed:"
		cat "$logs/$p"
	fi
done

grep -h '^--- ' "$logs"/* || true
ran=$(cat "$logs"/* | grep -c '^--- ' || true)
echo "$ran of ${#tests[@]} tests ran"
[ "$failed" -eq 0 ] && [ "$ran" -eq "${#tests[@]}" ]

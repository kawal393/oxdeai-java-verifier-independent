#!/bin/sh
# Run one named corpus (or all four, in the #426 milestone order) and print
# its results table: case id | verdict | determining code | step | expected |
# match/mismatch.
#
# Usage:
#   ./run-corpus.sh authorization-precedence-v1.json
#   ./run-corpus.sh authorization-wire-encoding-v1.json
#   ./run-corpus.sh authorization-v1.json
#   ./run-corpus.sh canonicalization-v1.json
#   ./run-corpus.sh all
#
# Corpus files are resolved relative to the inputs tree first, then as given.
cd "$(dirname "$0")"
JDK="${JDK_HOME:-}"
INPUTS="${INPUTS:-inputs/docs/spec}"

if [ ! -d classes ]; then
    ./build.sh >/dev/null
fi

run_one() {
    name="$1"
    case "$name" in
        *authorization-precedence-v1.json) mode=precedence ;;
        *authorization-wire-encoding-v1.json) mode=wire ;;
        *authorization-v1.json) mode=authz ;;
        *canonicalization-v1.json) mode=canon ;;
        *) echo "unknown corpus: $name" >&2; return 2 ;;
    esac
    file="$name"
    if [ ! -f "$file" ]; then
        found=$(find "$INPUTS" -name "$(basename "$name")" | head -n 1)
        if [ -n "$found" ]; then file="$found"; fi
    fi
    echo "== $name ($mode) =="
    "${JDK:+$JDK/bin/}java" -cp classes CorpusRunner "$mode" "$file"
}

if [ "$1" = "all" ]; then
    rc=0
    run_one authorization-precedence-v1.json || rc=1
    echo
    run_one authorization-wire-encoding-v1.json || rc=1
    echo
    run_one authorization-v1.json || rc=1
    echo
    run_one canonicalization-v1.json || rc=1
    exit $rc
else
    run_one "$1"
fi

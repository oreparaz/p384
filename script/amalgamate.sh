#!/bin/sh
set -eu

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
check=
if [ "${1:-}" = --check ]; then
    check=--check
    shift
fi
if [ "$#" -gt 1 ]; then
    printf 'Usage: %s [--check] [bearssl-0.6.tar.gz]\n' "$0" >&2
    exit 2
fi

if [ "$#" -eq 1 ]; then
    archive=$1
else
    archive=$(mktemp "${TMPDIR:-/tmp}/p384-amalgamate.XXXXXX")
    trap 'unlink "$archive"' EXIT
    curl --fail --silent --show-error --location --proto '=https' \
        --proto-redir '=https' https://www.bearssl.org/bearssl-0.6.tar.gz \
        --output "$archive"
fi

if [ -n "$check" ]; then
    python3 "$script_dir/amalgamate.py" "$check" "$archive"
else
    python3 "$script_dir/amalgamate.py" "$archive"
fi

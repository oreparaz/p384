#!/bin/sh
# The same checks run here and in GitHub Actions.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

mode=${1:-native}
if [ "$#" -gt 0 ]; then
    shift
fi
jobs=${JOBS:-2}
run_builds=
if [ "$mode" != regenerate ]; then
    mkdir -p "$root/build-ci"
    run_builds=$(mktemp -d "$root/build-ci/$mode.XXXXXX")
    printf 'Build outputs: %s\n' "$run_builds"
fi

baseline() {
    make -j "$jobs" BUILD_DIR="$run_builds/baseline" "$@"
}

fast() {
    profile=$1
    shift
    make -C p384-fast -j "$jobs" BUILD_DIR="$run_builds/$profile" "$@"
}

case "$mode" in
    native)
        baseline test lib
        fast auto test lib
        fast portable P384_BACKEND=portable test
        fast portable-32 P384_BACKEND=portable CPPFLAGS="${CPPFLAGS:-} -DP384_FORCE_32BIT" test
        for window in 2 3 4 5 6 7 8; do
            fast "compact-w$window" P384_BACKEND=compact P384_G_WINDOW="$window" test
        done
        ;;
    sanitizers)
        flags='-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all'
        # Stack watermarks measure the native stack. ASan may move locals
        # to a fake stack, so measure stack use in the regular jobs.
        baseline CFLAGS="$flags" test-functional
        fast portable P384_BACKEND=portable CFLAGS="$flags" test-functional
        fast compact P384_BACKEND=compact CFLAGS="$flags" test-functional
        ;;
    regenerate)
        if [ -n "${BEARSSL_ARCHIVE:-}" ]; then
            ./script/amalgamate.sh --check "$BEARSSL_ARCHIVE"
        else
            ./script/amalgamate.sh --check
        fi
        make -C p384-fast check-table
        ;;
    cross)
        target=${1:-test}
        case "$target" in
            test|stack) ;;
            *) printf 'cross expects test or stack\n' >&2; exit 2 ;;
        esac
        baseline "$target"
        fast auto "$target"
        fast compact P384_BACKEND=compact "$target"
        ;;
    m4)
        if [ "$#" -ne 1 ]; then
            printf 'Usage: %s m4 /path/to/cyclebench-m4\n' "$0" >&2
            exit 2
        fi
        checkout=$1
        python3 p384-fast/tests/tools/cyclebench_m4.py "$checkout" \
            --backend compact --smoke --output "$run_builds/unrolled"
        python3 p384-fast/tests/tools/cyclebench_m4.py "$checkout" \
            --backend compact --smoke --compact-loop --output "$run_builds/rolled"
        ;;
    *)
        printf 'Usage: %s [native|sanitizers|regenerate|cross [test|stack]|m4 CHECKOUT]\n' "$0" >&2
        exit 2
        ;;
esac

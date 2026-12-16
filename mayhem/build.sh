#!/usr/bin/env bash
# mayhem/build.sh — build qdl's fuzz harnesses and its test suite (re-runnable, offline).
#   build/fuzz  sanitized + SanCov meson build; harness objects are linked from here
#   build/afl   sanitized afl-clang-fast build of the qdl CLI (programmer target)
#   build/test  normal-flags build with the cmocka unit tests (mayhem/test.sh runs it)
# All three live under upstream's gitignored /build/.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "${SRC:-/mayhem}"
SRCDIR=$PWD

# meson_setup <dir> <cc> <cflags> <ldflags> <tests>: configure once; later runs reuse the dir.
meson_setup() {
  local dir=$1 cc=$2 cflags=$3 ldflags=$4 tests=$5
  if [ ! -f "$dir/build.ninja" ]; then
    CC="$cc" CFLAGS="$cflags" LDFLAGS="$ldflags" \
      meson setup "$dir" -Ddebug=false -Doptimization=1 -Dtests="$tests" \
        -Dnbdkit=disabled -Dudev=disabled -DVERSION=mayhem
  fi
}

# 1) Fuzz build: every source with the sanitizers, DWARF 3 and SanCov (fuzzer-no-link).
#    Only objects and the static lib are built here; the harnesses do the linking.
meson_setup build/fuzz "$CC" "$SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link" "$SANITIZER_FLAGS" disabled
objs=$(ninja -C build/fuzz -t targets all | sed -n 's|^\(qdl\.p/[^:]*\.o\):.*|\1|p' | grep -v '/qdl\.c\.o$' | grep -v 'src_qdl\.c\.o$' || true)
# shellcheck disable=SC2086
ninja -C build/fuzz -j"$MAYHEM_JOBS" libqdl_common.a $objs
# gpt.c caches the parsed GPT table in two file-statics; make them global symbols so
# fuzz_firehose can free and reset the table after every input (no upstream source edit).
gpt_o=$(printf '%s\n' $objs | grep 'gpt\.c\.o$')
[ -n "$gpt_o" ] || { echo "build.sh: gpt.c.o not found in build/fuzz" >&2; exit 1; }
objcopy --globalize-symbol=gpt_partitions --globalize-symbol=gpt_partitions_last "build/fuzz/$gpt_o"
OBJS=()
for o in $objs; do OBJS+=("build/fuzz/$o"); done
DEPS_CFLAGS=$(pkg-config --cflags libxml-2.0 libusb-1.0 libzip)
DEPS_LIBS=$(pkg-config --libs libxml-2.0 libusb-1.0 libzip)

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o build/fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/fuzz/standalone_main.o

for h in sahara sahara_ramdump firehose firehose_block xml_loaders flashmap zip_bundle contents sparse disk_image; do
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -D_FILE_OFFSET_BITS=64 -Iinclude -Isrc -Ibuild/fuzz $DEPS_CFLAGS \
    -c "mayhem/harnesses/fuzz_$h.c" -o "build/fuzz/fuzz_$h.o"
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "build/fuzz/fuzz_$h.o" "${OBJS[@]}" \
    build/fuzz/libqdl_common.a build/fuzz/lsan_off.o $DEPS_LIBS -lm -o "$SRCDIR/fuzz_$h"
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "build/fuzz/fuzz_$h.o" build/fuzz/standalone_main.o "${OBJS[@]}" \
    build/fuzz/libqdl_common.a build/fuzz/lsan_off.o $DEPS_LIBS -lm -o "$SRCDIR/fuzz_$h-standalone"
done

# 2) AFL build of the qdl CLI: `qdl create-sahara-archive out @@` decodes a programmer
#    archive / sahara_config, whose cpio parser exit()s on bad hex, so it runs as a file-input target.
AFL_LSAN_LDFLAGS="$SRCDIR/build/afl-lsan_off.o"
mkdir -p build
afl-clang-fast $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o build/afl-lsan_off.o
meson_setup build/afl afl-clang-fast "$SANITIZER_FLAGS $DEBUG_FLAGS" "$SANITIZER_FLAGS $AFL_LSAN_LDFLAGS" disabled
ninja -C build/afl -j"$MAYHEM_JOBS" qdl

# 3) Test suite with upstream's normal flags (meson defaults), incl. the cmocka unit tests.
if [ ! -f build/test/build.ninja ]; then
  env -u CFLAGS -u LDFLAGS CC="$CC" CFLAGS="$COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" \
    meson setup build/test -Dtests=enabled -Dnbdkit=disabled -Dudev=disabled -DVERSION=mayhem
fi
ninja -C build/test -j"$MAYHEM_JOBS"

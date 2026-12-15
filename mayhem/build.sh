#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Both build trees live under build/, which upstream's .gitignore already covers (SPEC §6.2 item 16).
FUZZ_DIR="$SRC/build/mayhem-fuzz"
TEST_DIR="$SRC/build/mayhem-test"
OMR_OPTS=(-DOMR_COMPILER=ON -DOMR_TEST_COMPILER=ON -DOMR_JITBUILDER=ON -DOMR_JITBUILDER_TEST=ON
          -DOMR_FVTEST=ON -DOMR_GC=ON -DOMR_DDR=OFF -DOMR_WARNINGS_AS_ERRORS=OFF)

# 1) Sanitized + coverage-instrumented OMR: the Tril compiler (Tril parser -> IL generator -> optimizer
#    -> x86 codegen), the tracegen/hookgen tools and the util/port/thread libraries the util harness links.
#    -fsanitize=fuzzer-no-link puts SanitizerCoverage on the project code, not only on the harness.
#    Two UBSan checks are relaxed on the project because they fire on every input in OMR's design, not
#    on input-dependent bugs: `vptr` (the compiler's extensible classes static_cast OMR::X to TR::X,
#    e.g. compiler/env/OMRFrontEnd.cpp:54) and `shift-base` (`1 << 31` flag constants, e.g.
#    util/pool/pool.c:521, hit while the port/thread libraries start), and `alignment` (the x86 code
#    emitter writes instruction words at unaligned code-cache addresses, e.g.
#    compiler/runtime/Trampoline.cpp:218, legal on x86), and `enum` (sentinel values such as -1/255 are
#    stored in enum-typed fields, e.g. TR::RealRegister::RegNum and TR::DataTypes, on every compile),
#    and `function` (pool callbacks typed with void* are called through an OMRPortLibrary* pointer
#    type, util/pool/pool.c:380 -> util/omrutil/poolForPort.c:29).
#    ASan and the rest of UBSan halt.
#    lsan_off.o is linked into every executable of the tree (the CLI targets and the tools the build
#    itself runs), so leaks never abort a run (SPEC §6.2 item 15).
FUZZ_FLAGS="$SANITIZER_FLAGS -fno-sanitize=vptr,shift-base,alignment,enum,function -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
mkdir -p "$FUZZ_DIR"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$FUZZ_DIR/lsan_off.o"
cmake -S "$SRC" -B "$FUZZ_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Release "${OMR_OPTS[@]}" \
      -DCMAKE_C_FLAGS="$FUZZ_FLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS" \
      -DCMAKE_EXE_LINKER_FLAGS="$FUZZ_DIR/lsan_off.o" \
      -DCMAKE_C_FLAGS_RELEASE="-O1" -DCMAKE_CXX_FLAGS_RELEASE="-O1"
cmake --build "$FUZZ_DIR" -j"$MAYHEM_JOBS" --target tril_compiler tracegen omrutil omrport j9thrstatic j9pool j9avl j9hashtable

# 2) libFuzzer harnesses over the util scanners and the port library memory/string APIs
#    (+ their standalone reproducers).
INC=(-I"$FUZZ_DIR" -I"$SRC/include_core" -I"$FUZZ_DIR/include_core" -I"$FUZZ_DIR/port" -I"$FUZZ_DIR/thread")
LIBS=$(for l in omrutil omrport j9thrstatic j9pool j9avl j9hashtable; do find "$FUZZ_DIR" -name "lib$l.a" | head -1; done)
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FUZZ_DIR/standalone_main.o"
UB_RELAX="-fno-sanitize=vptr,shift-base,alignment,enum,function"
for h in fuzz_omrutil fuzz_omrport; do
  $CXX $SANITIZER_FLAGS $UB_RELAX -fsanitize=fuzzer-no-link $DEBUG_FLAGS "${INC[@]}" -c "$SRC/mayhem/harnesses/$h.cpp" -o "$FUZZ_DIR/$h.o"
  $CXX $SANITIZER_FLAGS $UB_RELAX $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FUZZ_DIR/$h.o" "$FUZZ_DIR/lsan_off.o" \
       -Wl,--start-group $LIBS -Wl,--end-group -lpthread -ldl -lm -lrt -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $UB_RELAX $DEBUG_FLAGS "$FUZZ_DIR/standalone_main.o" "$FUZZ_DIR/$h.o" "$FUZZ_DIR/lsan_off.o" \
       -Wl,--start-group $LIBS -Wl,--end-group -lpthread -ldl -lm -lrt -o "$SRC/$h-standalone"
done

# 2b) libFuzzer harnesses over the Tril compiler CLI's code (tril_compiler, tril_vp), compiled and
#     linked exactly like the upstream tril_compiler with the commands CMake generated for it: the
#     harness takes the place of the CLI's main object, and the link adds $LIB_FUZZING_ENGINE (or the standalone driver for the -standalone reproducer).
#     fuzz_cli <cli ninja target> <cli main object> <harness> <output> [extra compile flags...]
fuzz_cli() {
  local tgt=$1 mainobj=$2 src=$3 out=$4; shift 4
  local obj="mayhem-$out.o" cc ld
  cc=$(ninja -C "$FUZZ_DIR" -t commands "$mainobj" | tail -1)
  cc=$(sed -E -e "s# -MD -MT [^ ]+ -MF [^ ]+##" -e "s# -o [^ ]+# -o $obj#" -e "s# -c [^ ]+# -c $src#" <<<"$cc")
  ld=$(ninja -C "$FUZZ_DIR" -t commands "$tgt" | tail -1)
  ld=$(sed -E -e "s#-Xlinker --dependency-file=[^ ]+##" -e "s# $mainobj # $obj #" <<<"$ld")
  (cd "$FUZZ_DIR"
   eval "$cc $*"
   eval "$(sed -E "s# -o [^ ]+# -o $SRC/$out $LIB_FUZZING_ENGINE#" <<<"$ld")"
   eval "$(sed -E "s# -o [^ ]+# -o $SRC/$out-standalone standalone_main.o#" <<<"$ld")")
}
TRIL_MAIN=fvtest/tril/tril/CMakeFiles/tril_compiler.dir/compiler.cpp.o
fuzz_cli tril_compiler "$TRIL_MAIN" "$SRC/mayhem/harnesses/fuzz_tril.cpp" fuzz_tril_compiler
fuzz_cli tril_compiler "$TRIL_MAIN" "$SRC/mayhem/harnesses/fuzz_tril.cpp" fuzz_tril_vp -DTRIL_VP
# tracegen: the TDF parser and the header/pdat/C writers in process (TraceGen::generate on a scratch file).
fuzz_cli tracegen tools/tracegen/CMakeFiles/tracegen.dir/main.cpp.o "$SRC/mayhem/harnesses/fuzz_tracegen.cpp" fuzz_tracegen

# 2c) hookgen stays a file-input CLI target (it ends the process with exit(1) on a missing XML child,
#     tools/hookgen/HookGen.cpp getChildText, so it cannot run in process), built with AFL++
#     instrumentation (afl: true in its Mayhemfile) plus ASan+UBSan, in its own CMake tree under build/
#     (gitignored). Only the tool and its library (pugixml) build.
AFL_DIR="$SRC/build/mayhem-afl"
AFL_FLAGS="$SANITIZER_FLAGS -fno-sanitize=vptr,shift-base,alignment,enum,function $DEBUG_FLAGS"
mkdir -p "$AFL_DIR"
CC=afl-clang-fast CXX=afl-clang-fast++ AFL_QUIET=1 \
  cmake -S "$SRC" -B "$AFL_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Release "${OMR_OPTS[@]}" \
      -DCMAKE_C_FLAGS="$AFL_FLAGS" -DCMAKE_CXX_FLAGS="$AFL_FLAGS" \
      -DCMAKE_EXE_LINKER_FLAGS="$FUZZ_DIR/lsan_off.o" \
      -DCMAKE_C_FLAGS_RELEASE="-O1" -DCMAKE_CXX_FLAGS_RELEASE="-O1"
AFL_QUIET=1 cmake --build "$AFL_DIR" -j"$MAYHEM_JOBS" --target hookgen
rm -f "$SRC/tracegen-afl"
for t in hookgen; do
  cp -f "$(find "$AFL_DIR" -type f -name "$t" -perm -u+x | head -1)" "$SRC/$t-afl"
done

# 3) Test suite with the project's NORMAL flags (separate tree): omralgotest (AVL/hashtable/pool/hook
#    gtests over golden data) and an un-sanitized tril_compiler / tracegen for known-output checks.
cmake -S "$SRC" -B "$TEST_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Release "${OMR_OPTS[@]}" \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$TEST_DIR" -j"$MAYHEM_JOBS" --target omralgotest omrutiltest tril_compiler tracegen

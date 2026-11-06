#!/usr/bin/env bash
# Measure how much of a target a set of seed files covers, the way the central
# evaluator does it: one-shot binary (no fuzzing engine), GCC --coverage (gcov),
# union over every seed given.
#
#   ./tools/seed_coverage.sh cjson corpora/cjson-fuzz
#   ./tools/seed_coverage.sh cjson seed1 seed2 seed3
#   ./tools/seed_coverage.sh cjson corpora/x --per-seed   # marginal contribution
#
# Output: covered branches / total branches (and the line equivalent), which is
# the number the lab website shows as "coverage".
#
# The gcov binary is built once into build/<slug>/bin-gcov/target and reused.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"

slug="${1:-}"
shift || true
if [[ -z "$slug" || $# -eq 0 ]]; then
  echo "Usage: $0 <slug> <seed-file-or-dir> [...] [--per-seed]" >&2
  exit 2
fi

per_seed=0
seeds=()
for arg in "$@"; do
  case "$arg" in
    --per-seed) per_seed=1 ;;
    *)
      if [[ -d "$arg" ]]; then
        while IFS= read -r f; do seeds+=("$f"); done < <(find "$arg" -maxdepth 1 -type f | sort)
      elif [[ -f "$arg" ]]; then
        seeds+=("$arg")
      else
        echo "no such seed: $arg" >&2
        exit 2
      fi
      ;;
  esac
done
if [[ ${#seeds[@]} -eq 0 ]]; then
  echo "no seed files found" >&2
  exit 2
fi

# ---------------------------------------------------------------------------
# Build the one-shot, coverage-instrumented binary (the evaluator's shape).
# ---------------------------------------------------------------------------
bin_dir="build/$slug/bin-gcov"
target="$bin_dir/target"

build_oneshot() {
  mkdir -p "$bin_dir"
  [[ -d "source-repos/$slug" ]] || {
    echo "Run ./scripts/fetch-sources.sh $slug first." >&2
    exit 1
  }
  # The driver is C (`malloc` without a cast), so compile it as C and link it
  # into the C++ targets too — g++ would reject it.
  gcc -O0 --coverage -x c -c examples/standalone_main.c -o "$bin_dir/driver.o"
  case "$slug" in
    cjson)
      gcc -O0 --coverage -I "source-repos/$slug" \
        "$bin_dir/driver.o" \
        "source-repos/$slug/fuzzing/cjson_read_fuzzer.c" \
        "source-repos/$slug/cJSON.c" \
        -o "$target"
      ;;
    pugixml)
      g++ -O0 --coverage -std=c++11 -I "source-repos/$slug/src" \
        "$bin_dir/driver.o" \
        "source-repos/$slug/tests/fuzz_parse.cpp" \
        "source-repos/$slug/src/pugixml.cpp" \
        -o "$target"
      ;;
    tinyxml2)
      # Same layout problem as the build recipe: the harness includes
      # "tinyxml2/tinyxml2.h" while the pinned checkout may keep it at the root.
      local shim="build/$slug/include-shim"
      mkdir -p "$shim/tinyxml2"
      local header=""
      for candidate in "source-repos/$slug/include/tinyxml2.h" "source-repos/$slug/tinyxml2.h"; do
        if [[ -f "$candidate" ]]; then header="$candidate"; break; fi
      done
      [[ -n "$header" ]] && ln -sfn "$(cd "$(dirname "$header")" && pwd)/$(basename "$header")" \
        "$shim/tinyxml2/tinyxml2.h"
      g++ -O0 --coverage -std=c++11 -I "$shim" -I "source-repos/$slug/include" -I "source-repos/$slug" \
        "$bin_dir/driver.o" \
        "targets/$slug/oss-fuzz/xmltest2.cpp" \
        "source-repos/$slug/tinyxml2.cpp" \
        -o "$target"
      ;;
    muparser)
      # C++ parser plus the C API shim the harness drives. muParserTest.cpp is
      # the library's own gtest suite and is never linked, so skip it.
      # -DMUPARSER_DLL is what CMakeLists.txt sets for the muparser target; it is
      # the guard around muParserDLL.cpp, i.e. the whole C API the harness uses.
      local mu_objs=()
      local f
      for f in "source-repos/$slug"/src/*.cpp; do
        case "$f" in *muParserTest.cpp) continue ;; esac
        g++ -O0 --coverage -std=c++11 -DMUPARSER_DLL -I "source-repos/$slug/include" \
          -c "$f" -o "$bin_dir/$(basename "${f%.cpp}").o"
        mu_objs+=("$bin_dir/$(basename "${f%.cpp}").o")
      done
      g++ -O0 --coverage -std=c++11 -I "source-repos/$slug/include" \
        "$bin_dir/driver.o" \
        "targets/$slug/oss-fuzz/c_api_fuzzer.cc" \
        "${mu_objs[@]}" -o "$target"
      ;;
    giflib)
      # giflib has no configure step, so instrument the sources directly rather
      # than reusing build-target.sh's sanitiser objects: a gcov build must not
      # be mixed with ASan objects from an earlier campaign.
      local objs=()
      local f
      for f in dgif_lib egif_lib gifalloc gif_err gif_font gif_hash \
               openbsd-reallocarray qprintf; do
        gcc -O0 --coverage -std=gnu99 -I "source-repos/$slug" \
          -c "source-repos/$slug/$f.c" -o "$bin_dir/$f.o"
        objs+=("$bin_dir/$f.o")
      done
      g++ -O0 --coverage -std=c++11 -I "source-repos/$slug" \
        "$bin_dir/driver.o" \
        "targets/$slug/oss-fuzz/dgif_target.cc" \
        "targets/$slug/oss-fuzz/dgif_fuzz_common.cc" \
        "${objs[@]}" -o "$target"
      ;;
    *)
      echo "  ./scripts/build-target.sh $slug libfuzzer   (container route)" >&2
      exit 2
      ;;
  esac
}

if [[ ! -x "$target" ]] || ! compgen -G "$bin_dir/*.gcno" >/dev/null \
   || [[ "examples/standalone_main.c" -nt "$target" ]]; then
  echo "== building $target" >&2
  build_oneshot
fi

# ---------------------------------------------------------------------------
# Run the seeds and read the counters.
# ---------------------------------------------------------------------------
gcda_of() { ls "$bin_dir"/*.gcda 2>/dev/null || true; }

# report <gcno...>: print "taken total" over every counter file.
report() {
  local taken=0 total=0 lines_done=0 lines_total=0
  local out
  out="$(gcov -b -c -o "$bin_dir" "$@" 2>&1 || true)"
  while IFS= read -r line; do
    case "$line" in
      "Taken at least once:"*)
        pct="${line#*:}"; pct="${pct%%%*}"
        num="${line##*of }"
        taken=$(awk -v a="$taken" -v b="$pct" -v n="$num" 'BEGIN{printf "%d", a + (b/100)*n + 0.5}')
        total=$(( total + ${num//[!0-9]/} ))
        ;;
      "Lines executed:"*)
        pct="${line#*:}"; pct="${pct%%%*}"
        num="${line##*of }"
        lines_done=$(awk -v a="$lines_done" -v b="$pct" -v n="$num" 'BEGIN{printf "%d", a + (b/100)*n + 0.5}')
        lines_total=$(( lines_total + ${num//[!0-9]/} ))
        ;;
    esac
  done <<< "$out"
  echo "$taken $total $lines_done $lines_total"
}

gcno_files() { ls "$bin_dir"/*.gcno 2>/dev/null || true; }

# Feed every seed to the one-shot binary. The path list can be far longer than
# the kernel's 2 MB argv limit (pugixml ends up with tens of thousands of files),
# so hand them over in batches; the gcov counters accumulate across runs.
run_seeds() {
  local -a abs=()
  local s
  for s in "${seeds[@]}"; do abs+=("$here/$s"); done
  ( cd "$bin_dir" && printf '%s\0' "${abs[@]}" | xargs -0 -n 400 ./target ) >/dev/null 2>&1 || true
}

mapfile -t gcno < <(gcno_files)
if [[ ${#gcno[@]} -eq 0 ]]; then
  echo "no .gcno in $bin_dir — rebuild the binary" >&2
  exit 1
fi

# Union over every seed: counters accumulate across the batched runs.
rm -f "$bin_dir"/*.gcda
run_seeds
read -r taken total done_lines total_lines <<< "$(report "${gcno[@]}")"

pct_branch=$(awk -v t="$taken" -v n="$total" 'BEGIN{ if (n>0) printf "%.2f", 100*t/n; else print "0.00" }')
pct_line=$(awk -v t="$done_lines" -v n="$total_lines" 'BEGIN{ if (n>0) printf "%.2f", 100*t/n; else print "0.00" }')
printf 'union of %d seed(s): branches %d/%d = %s%%   lines %d/%d = %s%%\n' \
  "${#seeds[@]}" "$taken" "$total" "$pct_branch" "$done_lines" "$total_lines" "$pct_line"

if [[ "$per_seed" == "1" ]]; then
  echo
  echo "per-seed standalone coverage (run alone, so it never depends on order):"
  printf '%8s %8s %8s  %s\n' taken pct size seed
  for seed in "${seeds[@]}"; do
    rm -f "$bin_dir"/*.gcda
    ( cd "$bin_dir" && ./target "$here/$seed" >/dev/null 2>&1 ) || true
    read -r s_taken s_total _ _ <<< "$(report "${gcno[@]}")"
    size=$(stat -c %s "$seed")
    printf '%8d %8s %8d  %s\n' "$s_taken" \
      "$(awk -v t="$s_taken" -v n="$total" 'BEGIN{printf "%.2f", 100*t/n}')" \
      "$size" "$seed"
  done
  # Union restored.
  rm -f "$bin_dir"/*.gcda
  run_seeds
fi

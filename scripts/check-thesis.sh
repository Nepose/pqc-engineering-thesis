#!/usr/bin/env bash
# check-thesis.sh -- build the thesis from a pristine copy of the tracked files
# and run the quality gates. Same script locally and in CI.
#
#   scripts/check-thesis.sh [--mode draft|submission] [--out DIR]
#                           [--overfull-pt N] [--skip-build] [--repo DIR]
#
# Exit code 0 = no gate at FAIL level failed, 1 = at least one did.
# Writes: DIR/report.md (job summary), DIR/main.pdf, DIR/build/ (logs).
# Never writes into the repository. Works with bash 3.2 (macOS) and GNU bash.
#
# Forbidden-content patterns are NOT stored in the repository (it is public).
# They are read from, in this order:
#   1. env FORBIDDEN_PATTERNS  (CI: a GitHub Actions secret), one ERE per line
#   2. file $FORBIDDEN_FILE, default ~/.config/pqc-thesis/forbidden.txt
# Matches are reported as file:line only, never with the matching text,
# because CI logs of a public repository are public.
set -u

MODE=draft
OUT=""
OVERFULL_PT=10      # an overfull box wider than this many pt is "bad"
SKIP_BUILD=0
REPO_ARG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --overfull-pt) OVERFULL_PT="$2"; shift 2 ;;
    --repo) REPO_ARG="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$MODE" in draft|submission) ;; *) echo "mode must be draft or submission" >&2; exit 2 ;; esac

[ -n "$REPO_ARG" ] || REPO_ARG="$(dirname "$0")/.."
REPO="$(cd "$REPO_ARG" && git rev-parse --show-toplevel)" || exit 2
[ -n "$OUT" ] || OUT="$REPO/build-ci"      # default only for local use; pass --out to keep the repo clean
mkdir -p "$OUT" || exit 2
OUT="$(cd "$OUT" && pwd)"
WORK="$OUT/src"; BUILD="$OUT/build"; REPORT="$OUT/report.md"
rm -rf "$WORK" "$BUILD"; mkdir -p "$WORK" "$BUILD"
: > "$REPORT"

FAILS=0; WARNS=0
ROWS="$OUT/rows.tmp"; : > "$ROWS"
PATFILE="$OUT/patterns.tmp"
trap 'rm -f "$PATFILE"' EXIT

# gate NAME COUNT DRAFT_LEVEL SUBMISSION_LEVEL DETAIL
# level is FAIL, WARN or INFO. COUNT>0 means the gate found something.
gate() {
  local name="$1" count="$2" ld="$3" ls="$4" detail="$5" level status
  if [ "$MODE" = submission ]; then level="$ls"; else level="$ld"; fi
  if [ "$count" -gt 0 ] 2>/dev/null; then
    status="$level"
    [ "$level" = FAIL ] && FAILS=$((FAILS+1))
    [ "$level" = WARN ] && WARNS=$((WARNS+1))
  else
    status="ok"
  fi
  printf '| %s | %s | %s | %s |\n' "$name" "$count" "$status" "$detail" >> "$ROWS"
  printf '%-34s %6s  %s\n' "$name" "$count" "$status"
}
info() { printf '| %s | %s | info | %s |\n' "$1" "$2" "$3" >> "$ROWS"; printf '%-34s %6s  info\n' "$1" "$2"; }

count_lines() { # count_lines FILE ERE -> number of matching lines (0 if no file)
  [ -f "$1" ] || { echo 0; return; }
  grep -Ec "$2" "$1" 2>/dev/null || true
}

echo "== thesis checks, mode=$MODE, out=$OUT =="

# ---------------------------------------------------------------- tracked sources
# Pristine copy of exactly the tracked files: proves the build does not rely on
# build/, ignored files or untracked files (clean-checkout check).
( cd "$REPO" && git ls-files -z | tar --null -T - -cf - ) | tar -xf - -C "$WORK" || exit 2
# Files deleted in the working tree but still tracked make tar warn; ignore.

# ---------------------------------------------------------------- build
BUILD_RC=0; PAGES="?"
if [ "$SKIP_BUILD" -eq 0 ]; then
  if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(cd "$REPO" && git log -1 --format=%ct 2>/dev/null || date +%s)"
  fi
  export SOURCE_DATE_EPOCH FORCE_SOURCE_DATE=1
  ( cd "$WORK" && latexmk -pdf -interaction=nonstopmode -halt-on-error -file-line-error \
      -outdir="$BUILD" main.tex > "$BUILD/latexmk.out" 2>&1 )
  BUILD_RC=$?
  [ -f "$BUILD/main.pdf" ] && cp "$BUILD/main.pdf" "$OUT/main.pdf"
  PAGES=""
  if command -v pdfinfo >/dev/null 2>&1 && [ -f "$OUT/main.pdf" ]; then
    PAGES="$(pdfinfo "$OUT/main.pdf" 2>/dev/null | awk '/^Pages:/{print $2}')"
  fi
  if [ -z "$PAGES" ]; then   # the log wraps lines at 79 chars: join before matching
    PAGES="$(grep -A3 'Output written on' "$BUILD/main.log" 2>/dev/null | tr -d '\n' \
      | sed -n 's/.*(\([0-9][0-9]*\) pages.*/\1/p')"
  fi
  [ -n "$PAGES" ] || PAGES="?"
fi
LOG="$BUILD/main.log"; BLG="$BUILD/main.blg"
if [ "$SKIP_BUILD" -eq 0 ]; then
  [ "$BUILD_RC" -ne 0 ] && BUILD_N=1 || BUILD_N=0
  gate "LaTeX build (latexmk)" "$BUILD_N" FAIL FAIL "exit code $BUILD_RC; see build/latexmk.out and main.log in the artifact"
fi

# ---------------------------------------------------------------- log checks
if [ -f "$LOG" ]; then
  gate "Undefined references" "$(count_lines "$LOG" 'LaTeX Warning: Reference .* undefined')" FAIL FAIL "shown as ?? in the PDF"
  gate "Undefined citations" "$(count_lines "$LOG" 'Citation .* undefined')" FAIL FAIL "shown as [?] in the PDF"
  gate "Multiply-defined labels" "$(count_lines "$LOG" 'multiply defined')" FAIL FAIL "duplicate \\label"
  # Biber: the .blg file has WARN / ERROR lines
  gate "Biber errors" "$(count_lines "$BLG" '(^|[[:space:]])ERROR -')" FAIL FAIL "see main.blg"
  gate "Biber warnings" "$(count_lines "$BLG" '(^|[[:space:]])WARN -')" WARN FAIL "see main.blg"
  gate "Cited but missing in .bib" "$(count_lines "$BLG" "didn't find a database entry")" FAIL FAIL "key not in bibliografia.bib"
  # Overfull boxes wider than the threshold (pt)
  BIG="$(sed -n 's/^Overfull \\[hv]box (\([0-9.]*\)pt too [a-z]*).*/\1/p' "$LOG" | awk -v t="$OVERFULL_PT" '$1+0>t' | wc -l | tr -d ' ')"
  ALLO="$(count_lines "$LOG" '^Overfull')"
  gate "Overfull boxes > ${OVERFULL_PT}pt" "$BIG" WARN FAIL "of $ALLO overfull boxes in total"
  gate "Font/shape substitutions" "$(count_lines "$LOG" '^LaTeX Font Warning')" WARN WARN "check the class fonts"
  info "LaTeX warnings (total)" "$(count_lines "$LOG" '^(LaTeX|Package) .*Warning')" "for the trend only"
fi
info "Pages" "$PAGES" "main.pdf"

# ---------------------------------------------------------------- source checks
TEXFILES="$OUT/texfiles.tmp"
( cd "$WORK" && git -C "$REPO" ls-files 'main.tex' 'tex/*.tex' | grep -v '^tex/template-examples/' ) > "$TEXFILES"
if command -v chktex >/dev/null 2>&1; then
  CHK=0
  RC=""
  if [ -f "$WORK/.chktexrc" ]; then RC="-l $WORK/.chktexrc"
  elif [ -f "$(dirname "$0")/../.chktexrc" ]; then RC="-l $(cd "$(dirname "$0")/.." && pwd)/.chktexrc"; fi
  # shellcheck disable=SC2086
  CHK="$( cd "$WORK" && xargs chktex -q -v0 $RC -f '%k:%n
' < "$TEXFILES" 2>/dev/null | grep -c . )"
  gate "chktex warnings+errors" "$CHK" WARN FAIL "rules in .chktexrc"
else
  info "chktex" "n/a" "chktex not installed"
fi
# \placeholder{...} calls (not the \newcommand), TODO/CHECK comments
PH="$( cd "$WORK" && xargs grep -h '\\placeholder{' < "$TEXFILES" | grep -vc '\\newcommand' )"
gate "\\placeholder calls" "$PH" INFO FAIL "unwritten parts; must be 0 on submission"
TD="$( cd "$WORK" && { xargs grep -hE '%[[:space:]]*(TODO|CHECK|FIXME)' < "$TEXFILES"; \
  grep -hE '%[[:space:]]*(TODO|CHECK|FIXME)' bibliografia.bib 2>/dev/null; } | grep -c . )"
gate "TODO/CHECK/FIXME comments" "$TD" INFO FAIL "in tex/, main.tex and bibliografia.bib; resolve before submission"
RAWTD="$( cd "$WORK" && xargs grep -hE '\\(todo|TODO)\{' < "$TEXFILES" | grep -c . )"
gate "Visible \\todo notes" "$RAWTD" WARN FAIL "would show in the PDF"

# ---------------------------------------------------------------- hygiene (public repo)
# 1. structural: the private notes folder must never be tracked
PRIV="$( cd "$REPO" && git ls-files | grep -c '^notes/' )"
gate "Private notes tracked" "$PRIV" FAIL FAIL "notes/ in git"

# 2. forbidden content, patterns kept outside the repo
if [ -n "${FORBIDDEN_PATTERNS:-}" ]; then
  printf '%s\n' "$FORBIDDEN_PATTERNS" | grep -v '^[[:space:]]*$' > "$PATFILE"
elif [ -f "${FORBIDDEN_FILE:-$HOME/.config/pqc-thesis/forbidden.txt}" ]; then
  grep -v '^[[:space:]]*$' "${FORBIDDEN_FILE:-$HOME/.config/pqc-thesis/forbidden.txt}" > "$PATFILE"
else
  : > "$PATFILE"
fi
chmod 600 "$PATFILE" 2>/dev/null
if [ -s "$PATFILE" ]; then
  # tracked text files: file:line only (no matched text printed)
  HITS="$( cd "$REPO" && git ls-files -z | xargs -0 grep -InHiE -f "$PATFILE" 2>/dev/null | cut -d: -f1,2 )"
  N="$(printf '%s' "$HITS" | grep -c . || true)"
  gate "Forbidden content in files" "$N" FAIL FAIL "$(printf '%s' "$HITS" | head -5 | tr '\n' ' ')"
  # tracked paths (e.g. a private folder added by mistake): count only
  NPATH="$( cd "$REPO" && git ls-files | grep -ciE -f "$PATFILE" || true )"
  gate "Forbidden tracked paths" "$NPATH" FAIL FAIL "paths matching the patterns"
  # commit messages (history): report short hashes only
  BADC=0; BADH=""
  for h in $(cd "$REPO" && git rev-list HEAD 2>/dev/null | head -2000); do
    if (cd "$REPO" && git log -1 --format='%an %ae %cn %ce%n%B' "$h") | grep -qiE -f "$PATFILE"; then
      BADC=$((BADC+1)); BADH="$BADH $(printf '%.8s' "$h")"
    fi
  done
  gate "Forbidden content in commits" "$BADC" WARN WARN "history rewrite is a manual decision;$BADH"
  # text of the built PDF
  if [ -f "$OUT/main.pdf" ] && command -v pdftotext >/dev/null 2>&1; then
    NP="$(pdftotext "$OUT/main.pdf" - 2>/dev/null | grep -ciE -f "$PATFILE" || true)"
    gate "Forbidden content in PDF text" "$NP" FAIL FAIL "lines matching in main.pdf"
  else
    info "Forbidden content in PDF text" "n/a" "no PDF or pdftotext not installed"
  fi
else
  # No patterns available (fork PR without secrets, or local without file)
  if [ "$MODE" = submission ]; then
    gate "Forbidden-content patterns" 1 FAIL FAIL "no FORBIDDEN_PATTERNS secret / forbidden.txt: check not run"
  else
    info "Forbidden-content check" "skipped" "no patterns configured"
  fi
fi

# ---------------------------------------------------------------- report
{
  echo "## Thesis build report (mode: $MODE)"
  echo
  echo "Pages: **$PAGES**  |  commit: \`$(cd "$REPO" && git rev-parse --short HEAD 2>/dev/null)\`"
  [ -f "$OUT/main.pdf" ] && echo "  |  sha256: \`$( (shasum -a 256 "$OUT/main.pdf" 2>/dev/null || sha256sum "$OUT/main.pdf") | cut -c1-16)...\`"
  echo
  echo "| Gate | Count | Result | Detail |"
  echo "|---|---|---|---|"
  cat "$ROWS"
  echo
  echo "FAIL: $FAILS, WARN: $WARNS"
} > "$REPORT"
rm -f "$ROWS" "$TEXFILES"
echo "-- FAIL: $FAILS, WARN: $WARNS (report: $REPORT)"
[ "$FAILS" -eq 0 ]

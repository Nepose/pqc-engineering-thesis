#!/usr/bin/env bash
# make-diff.sh OLD_REF [--out DIR] [--repo DIR]
# Builds DIR/diff.pdf: the thesis with changes since OLD_REF (a tag or commit)
# marked up by latexdiff (additions blue, deletions red strike-through).
# Best effort: latexdiff can emit invalid TeX when a whole section is deleted or
# a macro argument spans paragraphs. latexmk -f keeps going after such recoverable
# errors, so biber still runs and citations resolve; the PDF may have local glitches.
# The supervisor reads this instead of the whole text. Writes nothing into the repo.
set -u
OLD="${1:-}"; [ -n "$OLD" ] || { echo "usage: $0 OLD_REF [--out DIR] [--repo DIR]" >&2; exit 2; }
shift
OUT=""; REPO_ARG="$(dirname "$0")/.."
while [ $# -gt 0 ]; do
  case "$1" in --out) OUT="$2"; shift 2 ;; --repo) REPO_ARG="$2"; shift 2 ;; *) exit 2 ;; esac
done
REPO="$(cd "$REPO_ARG" && git rev-parse --show-toplevel)" || exit 2
[ -n "$OUT" ] || OUT="$REPO/build-diff"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
rm -rf "$OUT/old" "$OUT/new" "$OUT/build"; mkdir -p "$OUT/old" "$OUT/new" "$OUT/build"
( cd "$REPO" && git archive "$OLD" ) | tar -xf - -C "$OUT/old" || { echo "unknown ref $OLD" >&2; exit 2; }
( cd "$REPO" && git ls-files -z | tar --null -T - -cf - ) | tar -xf - -C "$OUT/new" || exit 2
# Flatten the \input chain on both sides, then diff. The class lives in src/ and is untouched.
( cd "$OUT/old" && latexpand --empty-comments main.tex > main-flat.tex 2>/dev/null ) || cp "$OUT/old/main.tex" "$OUT/old/main-flat.tex"
( cd "$OUT/new" && latexpand --empty-comments main.tex > main-flat.tex 2>/dev/null ) || cp "$OUT/new/main.tex" "$OUT/new/main-flat.tex"
if ! command -v latexpand >/dev/null 2>&1; then
  # Fall back to latexdiff's own flattening (needs the sources next to the file)
  ( cd "$OUT/new" && latexdiff --flatten ../old/main.tex main.tex > diff.tex )
else
  ( cd "$OUT/new" && latexdiff --type=UNDERLINE --exclude-textcmd="texttt,textbf,emph,textit,placeholder,footnote,caption,section,subsection,subsubsection" \
      ../old/main-flat.tex main-flat.tex > diff.tex )
fi
( cd "$OUT/new" && latexmk -f -pdf -interaction=nonstopmode -file-line-error -outdir="$OUT/build" diff.tex \
    > "$OUT/build/latexmk.out" 2>&1 ) || echo "diff build had errors (see build/latexmk.out); a partial PDF may exist" >&2
[ -f "$OUT/build/diff.pdf" ] && cp "$OUT/build/diff.pdf" "$OUT/diff.pdf" && echo "wrote $OUT/diff.pdf"

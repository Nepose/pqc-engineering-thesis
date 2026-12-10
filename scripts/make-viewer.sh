#!/usr/bin/env bash
# Add a commentable PDF viewer to the Pages site: Mozilla's PDF.js viewer with
# the Hypothesis client, one viewer page per PDF.
#
#   scripts/make-viewer.sh SITE_DIR PDFJS_DIST_ZIP HYPOTHESIS_GROUP_ID
#
# SITE_DIR holds latest/main.pdf and review/<N>/main.pdf. The zip is the
# pdfjs-<version>-dist.zip of a PDF.js release; the caller checks its SHA-256.
# Result: SITE_DIR/viewer/{build,web}/ and one page per PDF,
# viewer/web/latest.html and viewer/web/review-<N>.html.
#
# Each page loads only its own PDF: viewer.mjs is patched to ignore the ?file=
# parameter, and scripts/viewer/annotate.js takes the path from the page's
# <meta name="thesis-pdf">. The generic viewer.html is not published.
set -euo pipefail

site="${1:?site dir}"
zip="${2:?pdfjs dist zip}"
group="${3:?hypothesis group id}"
here="$(cd "$(dirname "$0")" && pwd)"

[[ "$group" =~ ^[A-Za-z0-9]+$ ]] || { echo "bad group id: $group" >&2; exit 1; }

viewer="$site/viewer"
rm -rf "$viewer"
mkdir -p "$viewer"
unzip -q "$zip" -d "$viewer"
test -f "$viewer/web/viewer.mjs" && test -f "$viewer/web/viewer.html" \
    || { echo "not a PDF.js dist zip: $zip" >&2; exit 1; }

# Not needed on the site: source maps, the sample PDF, the debugger (pdfBug).
find "$viewer" -name '*.map' -delete
rm -f "$viewer"/web/*.pdf "$viewer"/web/debugger.*

# Replace exactly one string in a file, or fail: a PDF.js update that changes
# the code must stop the build, not silently re-enable ?file=.
replace_once() {
    python3 - "$1" "$2" "$3" <<'EOF'
import sys
path, old, new = sys.argv[1:]
text = open(path, encoding="utf-8").read()
n = text.count(old)
if n != 1:
    sys.exit(f"{path}: expected 1 occurrence, found {n}: {old!r}")
open(path, "w", encoding="utf-8").write(text.replace(old, new))
EOF
}

replace_once "$viewer/web/viewer.mjs" \
    'file = params.get("file") ?? AppOptions.get("defaultUrl");' \
    'file = AppOptions.get("defaultUrl");'
# The built-in default would load the sample PDF, which is gone; make a page
# without a valid <meta> fail visibly instead.
replace_once "$viewer/web/viewer.mjs" \
    'value: "compressed.tracemonkey-pldi-09.pdf",' \
    'value: "",'

cp "$here/viewer/annotate.js" "$viewer/web/annotate.js"

# The viewer ships a strict Content-Security-Policy. Allow the Hypothesis
# client (embed.js from hypothes.is, the client bundles and styles from
# cdn.hypothes.is, the sidebar iframe from hypothes.is) and nothing more; the
# sidebar talks to the API from inside its iframe, so the viewer itself needs
# connections only to its own origin.
csp_old="default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'self'; img-src 'self' blob: data:; media-src blob:; font-src 'self' data:; connect-src * blob: data:; base-uri 'none'; form-action 'none';"
csp_new="default-src 'none'; script-src 'self' 'wasm-unsafe-eval' https://hypothes.is https://cdn.hypothes.is; worker-src 'self' blob:; style-src 'self' https://cdn.hypothes.is; img-src 'self' blob: data:; media-src blob:; font-src 'self' data:; connect-src 'self' blob: data:; frame-src https://hypothes.is; base-uri 'none'; form-action 'none';"
replace_once "$viewer/web/viewer.html" "$csp_old" "$csp_new"

# One page per PDF: the stock viewer.html plus the PDF path, the Hypothesis
# configuration and annotate.js, all before the PDF.js modules. "group" opens
# the sidebar on the review group for its members (others fall back to their
# default group). Not "groupsAllowlist": it filters the list after a group has
# been focused, which leaves members with an empty group menu.
make_page() {
    local name="$1" pdf="$2"
    local head
    head="<meta name=\"thesis-pdf\" content=\"../../$pdf\" />"
    head+="<script type=\"application/json\" class=\"js-hypothesis-config\">"
    head+="{\"openSidebar\": true, \"group\": \"$group\"}</script>"
    head+="<script src=\"annotate.js\"></script>"
    cp "$viewer/web/viewer.html" "$viewer/web/$name.html"
    replace_once "$viewer/web/$name.html" \
        '<script src="../build/pdf.mjs" type="module"></script>' \
        "$head"$'\n''<script src="../build/pdf.mjs" type="module"></script>'
}

if [ -f "$site/latest/main.pdf" ]; then make_page latest latest/main.pdf; fi
for dir in "$site"/review/*/; do
    [ -f "$dir/main.pdf" ] || continue
    n="$(basename "$dir")"
    [[ "$n" =~ ^[0-9]+$ ]] || { echo "unexpected review dir: $n" >&2; exit 1; }
    make_page "review-$n" "review/$n/main.pdf"
done
rm "$viewer/web/viewer.html"

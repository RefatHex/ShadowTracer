#!/usr/bin/env bash
# Render every editable Mermaid source in src/ to a >=300dpi PNG in out/.
# Reuses the Playwright Chromium already on this host (no second browser download).
# Usage: ./render.sh [name ...]   (no args = all). Continues past a failing diagram.
set -uo pipefail
cd "$(dirname "$0")"

CHROME="${CHROME:-/home/refat/.cache/ms-playwright/chromium-1243/chrome-linux64/chrome}"
MMDC=./node_modules/.bin/mmdc
SCALE="${SCALE:-4}"   # deviceScaleFactor; scale 4 ~= 360dpi at 6.5in placement

[ -x "$MMDC" ] || { echo "mmdc not installed — run: npm install"; exit 1; }
[ -x "$CHROME" ] || { echo "Chromium not found at $CHROME (set CHROME=...)"; exit 1; }

mkdir -p out
if [ "$#" -gt 0 ]; then names=("$@"); else names=(src/*.mmd); fi

fail=0
for f in "${names[@]}"; do
  [[ "$f" == src/* ]] || f="src/$f"; [[ "$f" == *.mmd ]] || f="$f.mmd"
  base=$(basename "$f" .mmd)
  if "$MMDC" -i "$f" -o "out/$base.png" -s "$SCALE" -b white \
       -p puppeteer.json -c mermaid-config.json >/dev/null 2>"out/$base.err"; then
    rm -f "out/$base.err"
    printf '  ok   %s  (%s)\n' "$base" "$(file -b out/$base.png | grep -oE '[0-9]+ x [0-9]+')"
  else
    printf '  FAIL %s  (see out/%s.err)\n' "$base" "$base"; fail=1
  fi
done
[ "$fail" -eq 0 ] && echo "all diagrams rendered" || echo "some diagrams FAILED"
exit $fail

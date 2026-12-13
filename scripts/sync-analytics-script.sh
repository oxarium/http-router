#!/usr/bin/env bash
# Copies the analytics script from the sdk repository (its one source,
# `src/snippet.ts`, built into `dist/a.js`) into assets/a.js and records
# where it came from in assets/a.js.pin. The router serves the copy as
# `/_oxarium/a.js` (contract/insights.md, "Collection"); a unit test fails
# when the copy and the pin disagree.
#   SDK_DIR=<path>   the sdk checkout (default ../sdk), built (`npm run build`)
set -euo pipefail
cd "$(dirname "$0")/.."
sdk="${SDK_DIR:-../sdk}"
cp "$sdk/dist/a.js" assets/a.js
commit=$(git -C "$sdk" log -1 --format=%H -- src/snippet.ts)
sum=$(sha256sum assets/a.js | cut -d' ' -f1)
printf 'sdk %s\nsha256 %s\n' "$commit" "$sum" > assets/a.js.pin
echo "assets/a.js: $(wc -c < assets/a.js) bytes from sdk $commit"

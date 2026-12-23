#!/bin/bash
# Download a complete immutable R10 release; no deployment or service changes.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run as root on the node.' >&2; exit 2; }
REF=${1:-}
[[ $REF =~ ^[a-fA-F0-9]{40}$ ]] || { echo 'Usage: bash download-r10.sh FULL_40_CHARACTER_GITHUB_COMMIT_SHA'; exit 2; }
BASE="https://raw.githubusercontent.com/workimirp201/freepbx-script/$REF"
DEST="/root/freepbx-care-r10-$REF"
[[ ! -L $DEST ]] || { echo 'Refusing symlink release directory.' >&2; exit 1; }
umask 077
mkdir -p -- "$DEST"
[[ ! -L $DEST/RUNTIME-SHA256SUMS && ! -L $DEST/RUNTIME-SHA256SUMS.partial ]] || exit 1
curl --proto '=https' --tlsv1.2 -fSL --retry 3 "$BASE/RUNTIME-SHA256SUMS" -o "$DEST/RUNTIME-SHA256SUMS.partial"
mv -- "$DEST/RUNTIME-SHA256SUMS.partial" "$DEST/RUNTIME-SHA256SUMS"
while read -r DIGEST NAME; do
  [[ $DIGEST =~ ^[a-f0-9]{64}$ && $NAME =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ && ${#NAME} -le 100 ]] || { echo 'Invalid release manifest'; exit 1; }
  [[ ! -L $DEST/$NAME && ! -L $DEST/$NAME.partial ]] || exit 1
  curl --proto '=https' --tlsv1.2 -fSL --retry 3 "$BASE/$NAME" -o "$DEST/$NAME.partial"
  mv -- "$DEST/$NAME.partial" "$DEST/$NAME"
done < "$DEST/RUNTIME-SHA256SUMS"
cd -- "$DEST"
sha256sum --check --strict RUNTIME-SHA256SUMS
for NAME in *.sh; do bash -n "$NAME"; chmod 700 -- "$NAME"; done
printf 'Verified R10 release folder: %s\n' "$DEST"
echo 'Download only: no timer, service, container or installed script was changed.'

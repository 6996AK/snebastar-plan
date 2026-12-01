#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
base="$PWD/server/runtime/steam"
mkdir -p "$base"
exec 9>"$base/.sync.lock"
flock -n 9 || exit 0
git fetch --quiet origin main
sha="$(git rev-parse FETCH_HEAD)"
dest="$base/snapshot-$sha"
if [ ! -f "$dest/steam.json" ]; then
  stage="$(mktemp -d "$base/.stage.XXXXXX")"
  trap 'rm -rf "$stage"' EXIT
  chmod 755 "$stage"
  git archive "$sha" steam.json steam-achievements | tar -x -C "$stage"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert isinstance(d.get("library"),list) and isinstance(d.get("finished"),dict)' "$stage/steam.json"
  mv "$stage" "$dest"
  trap - EXIT
fi
link="$base/.current-$$"
ln -s "snapshot-$sha" "$link"
mv -Tf "$link" "$base/current"
find "$base" -maxdepth 1 -type d -name 'snapshot-*' ! -path "$dest" -mtime +2 -exec rm -rf {} +

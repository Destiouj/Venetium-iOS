#!/bin/bash
# Copyright 2026 The Venetium-iOS Authors. GPL-3.0 (see LICENSE).
# The built-in ad blocker's lists (engine/venetium_ios/shell/vi_ad_block.h):
# EasyList and EasyPrivacy (https://easylist.to/, GPLv3 / CC BY-SA 3.0),
# converted by Chromium's ruleset_converter into an unindexed
# subresource_filter ruleset, then indexed by its indexing tool, as the
# browser reads them. The result is in $VI_OUT/venetium_filters:
# - filters.indexed;
# - version.txt: the lists' versions, then the index's checksum, which the
#   browser checks;
# - LICENSE.txt.
# app/'s Makefile puts the folder in Venetium.app/filters; without it nothing
# is blocked.
#
#   tools/build-filters.sh                        downloads the lists, then indexes
#   VI_FILTERS_OFFLINE=1 tools/build-filters.sh   the lists downloaded before
set -e
source "$(dirname "$0")/env.sh"
OUT="$VI_SRC/$VI_OUT"
LISTS="$VI_DOWNLOADS/filters"
DEST="$OUT/venetium_filters"
CONVERTER="$OUT/clang_x64/ruleset_converter"
INDEXER="$OUT/clang_x64/subresource_indexing_tool"

if [ ! -x "$CONVERTER" ] || [ ! -x "$INDEXER" ]; then
  echo "=== build the converter and the indexer (for this machine)"
  "$VI_ROOT/tools/ninja.sh" clang_x64/ruleset_converter \
    clang_x64/subresource_indexing_tool
fi

mkdir -p "$LISTS" "$DEST"
if [ -z "$VI_FILTERS_OFFLINE" ]; then
  for list in easylist easyprivacy; do
    echo "=== download $list.txt"
    curl -fsSL --retry 3 -o "$LISTS/$list.txt.new" \
      "https://easylist.to/easylist/$list.txt"
    mv -f "$LISTS/$list.txt.new" "$LISTS/$list.txt"
  done
fi

version_of() {
  sed -n 's/^! Version: *//p' "$LISTS/$1.txt" | head -1 | tr -d '\r'
}
VERSION="easylist-$(version_of easylist).easyprivacy-$(version_of easyprivacy)"

echo "=== convert and index ($VERSION)"
# (Their network rules only: their element hiding has Blink parse thousands
# of selectors for each document, some 30 MB more of a 32-bit address space
# on YouTube.)
"$CONVERTER" --input_format=filter-list --output_format=unindexed-ruleset \
  --input_files="$LISTS/easylist.txt,$LISTS/easyprivacy.txt" \
  --output_file_url="$DEST/filters.unindexed"
"$INDEXER" "$DEST/filters.unindexed" "$DEST/filters.indexed" \
  --version_output="$DEST/version.json" --content_version="$VERSION"
CHECKSUM="$(sed -n 's/.*"checksum": *\(-\{0,1\}[0-9]*\).*/\1/p' "$DEST/version.json")"
[ -n "$CHECKSUM" ] || { echo "no checksum in $DEST/version.json" >&2; exit 1; }
printf '%s\n%s\n' "$VERSION" "$CHECKSUM" > "$DEST/version.txt"
cp "$VI_ROOT/app/filters/LICENSE.txt" "$DEST/LICENSE.txt"
rm -f "$DEST/filters.unindexed" "$DEST/version.json"
echo "    $DEST: filters.indexed $(( $(stat -c%s "$DEST/filters.indexed") / 1024 )) KB, checksum $CHECKSUM"

# --- Milla-style AuBL 48-bit domain hash lists (HaGeZi + uBlockOrigin/uAssets) ---
echo "=== build AuBL domain blocklists (HaGeZi + uBlock Origin)"
HAGEZI="https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard"
UASSETS="https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters"

fetch_list() {
  local name="$1" url="$2"
  if [ -z "$VI_FILTERS_OFFLINE" ] || [ ! -s "$LISTS/$name" ]; then
    curl -fsSL --retry 3 -o "$LISTS/$name.new" "$url"
    mv -f "$LISTS/$name.new" "$LISTS/$name"
  fi
}

fetch_list "hagezi-light.txt"    "$HAGEZI/light-onlydomains.txt"
fetch_list "hagezi-normal.txt"   "$HAGEZI/multi-onlydomains.txt"
fetch_list "hagezi-pro.txt"      "$HAGEZI/pro-onlydomains.txt"
fetch_list "hagezi-proplus.txt"  "$HAGEZI/pro.plus-onlydomains.txt"
fetch_list "hagezi-tif-mini.txt" "$HAGEZI/tif.mini-onlydomains.txt"

for uf in filters badware privacy quick-fixes resource-abuse unbreak; do
  fetch_list "ublock-$uf.txt" "$UASSETS/$uf.txt"
done

python3 "$VI_ROOT/tools/build-aubl.py" "HaGeZi Light"             "$DEST/hagezi-light.aubl"    "$LISTS/hagezi-light.txt"
python3 "$VI_ROOT/tools/build-aubl.py" "HaGeZi Normal"            "$DEST/hagezi-normal.aubl"   "$LISTS/hagezi-normal.txt"
python3 "$VI_ROOT/tools/build-aubl.py" "HaGeZi Pro"               "$DEST/hagezi-pro.aubl"      "$LISTS/hagezi-pro.txt"
python3 "$VI_ROOT/tools/build-aubl.py" "HaGeZi Pro++"             "$DEST/hagezi-proplus.aubl"  "$LISTS/hagezi-proplus.txt"
python3 "$VI_ROOT/tools/build-aubl.py" "HaGeZi Threat Intel Mini" "$DEST/hagezi-tif-mini.aubl" "$LISTS/hagezi-tif-mini.txt"
python3 "$VI_ROOT/tools/build-aubl.py" "uBlock Origin"            "$DEST/ublock.aubl" \
  "$LISTS/ublock-filters.txt" "$LISTS/ublock-badware.txt" "$LISTS/ublock-privacy.txt" \
  "$LISTS/ublock-quick-fixes.txt" "$LISTS/ublock-resource-abuse.txt" "$LISTS/ublock-unbreak.txt"

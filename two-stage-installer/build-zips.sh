#!/usr/bin/env bash
# Build the two offline TWRP stage packages (31 ESP 512M / 32 system 45G / 33 userdata preserved).
# Usage: bash two-stage-installer/build-zips.sh [out_dir]
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OUT=${1:-"$HERE/dist"}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
# Fetch prebuilt binary/esp/adt/apfs payload bundle if not checked into source
if [ ! -f "$HERE/boot.img" ] || [ ! -f "$HERE/prebuilt/zstd" ]; then
  echo "Downloading payload asset bundle from installer-assets release..."
  curl -fsSL --retry 5 -L \
    "https://github.com/NekoMymaomao/iPadOS-nabu-Install/releases/download/installer-assets/installer-payload-assets.tar.gz" \
    -o "$WORK/assets.tar.gz"
  tar xzf "$WORK/assets.tar.gz" -C "$HERE"
fi

# 1. Cross-compile static ARM64 binaries (fallback to prebuilt locally committed ones if no cross gcc)
if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
  CC=aarch64-linux-gnu-gcc
else
  CC="clang --target=aarch64-linux-gnu --sysroot=/usr/aarch64-linux-gnu"
fi
$CC -static -O2 -o "$WORK/part165" "$HERE/src/part165.c"
$CC -static -O2 -o "$WORK/flash165" "$HERE/src/flash165.c"
$CC -static -O2 -o "$WORK/nabuadt" "$HERE/src/nabuadt.c"
$CC -static -O2 -o "$WORK/mountro" "$HERE/src/mountro.c"

pack() {
  python3 - "$1" "$2" <<'PY'
import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for dp, _, files in os.walk(src):
        for f in sorted(files):
            full = os.path.join(dp, f)
            rel = os.path.relpath(full, src)
            zi = zipfile.ZipInfo(rel)
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if rel.startswith('bin/') or rel.endswith('update-binary') else 0o644
            zi.external_attr = (mode | 0o100000) << 16
            with open(full, 'rb') as fh:
                z.writestr(zi, fh.read())
print("built", dst)
PY
}

P1="$WORK/p1"; P2="$WORK/p2"
mkdir -p "$P1/bin" "$P1/META-INF/com/google/android"
cp "$WORK/part165" "$P1/bin/part165"; chmod 755 "$P1/bin/part165"
cp "$HERE/meta/p1/META-INF/com/google/android/update-binary" "$P1/META-INF/com/google/android/update-binary"
cp "$HERE/meta/p1/META-INF/com/google/android/updater-script" "$P1/META-INF/com/google/android/updater-script"
cp "$HERE/meta/p1/说明.txt" "$P1/说明.txt"
chmod 755 "$P1/META-INF/com/google/android/update-binary"

mkdir -p "$P2/bin" "$P2/payload" "$P2/META-INF/com/google/android"
cp "$WORK/flash165" "$WORK/nabuadt" "$WORK/mountro" "$HERE/prebuilt/mkfs.fat" "$HERE/prebuilt/zstd" "$P2/bin/"
chmod 755 "$P2/bin/"*
cp -r "$HERE/esp" "$P2/payload/esp"
mkdir -p "$P2/payload/adt" "$P2/payload/apfs"
cp "$HERE/adt/"* "$P2/payload/adt/"
cp "$HERE/apfs/"* "$P2/payload/apfs/"
cp "$HERE/boot.img" "$P2/payload/boot.img"
cp "$HERE/meta/p2/META-INF/com/google/android/update-binary" "$P2/META-INF/com/google/android/update-binary"
cp "$HERE/meta/p2/META-INF/com/google/android/updater-script" "$P2/META-INF/com/google/android/updater-script"
cp "$HERE/meta/p2/说明.txt" "$P2/说明.txt"
chmod 755 "$P2/META-INF/com/google/android/update-binary"

PFIX="$WORK/p1fix"
mkdir -p "$PFIX/bin" "$PFIX/META-INF/com/google/android"
cp "$WORK/part165" "$PFIX/bin/part165"; chmod 755 "$PFIX/bin/part165"
cp "$HERE/meta/p1fix/META-INF/com/google/android/update-binary" "$PFIX/META-INF/com/google/android/update-binary"
cp "$HERE/meta/p1fix/META-INF/com/google/android/updater-script" "$PFIX/META-INF/com/google/android/updater-script"
cp "$HERE/meta/p1fix/说明.txt" "$PFIX/说明.txt"
chmod 755 "$PFIX/META-INF/com/google/android/update-binary"

mkdir -p "$OUT"
pack "$P1" "$OUT/iPadOS16.5-Step1-Partition-512MESP-45GSYS.zip"
pack "$P2" "$OUT/iPadOS16.5-Step2-Format-Install-512MESP-45GSYS.zip"
pack "$PFIX" "$OUT/iPadOS16.5-Fix-ESP512M-KeepUserdata.zip"
(cd "$OUT" && sha256sum *.zip > SHA256SUMS.txt)

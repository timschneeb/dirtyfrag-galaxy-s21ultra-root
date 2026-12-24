#!/usr/bin/env bash
# Build the GXDH KernelSU LKM (SM-G998B, 5.4.242-28575149-abG998BXXSBGXDH)
# with the v3.0 dpolicy/DEFEX code, then install it as the shipped artifact
# (app/src/main/assets/kko + the embedded jni/kko-kernelsu.ko copy).
#
# Why the extra steps below:
#  - Upstream builds this module through `ddk` (KernelSU's build tool) which
#    has no kernel Module.symvers: the resulting .ko has an EMPTY __versions
#    section, so the loader skips "disagrees about version of symbol" CRC
#    checks and resolves by name. Proven loadable on GXDH (stock KKO, and
#    every KernelSU release artifact). We reproduce that shape explicitly.
#  - Kernel symbols are all exported by the GXDH tree; modpost is run with
#    KBUILD_MODPOST_WARN=1 and without the kernel CRC dump.
#
# Usage: bash scripts/build-kko-gxdh.sh
set -euo pipefail

ROOT=/home/tim/exploit/old/gxdh-build
OUT="$ROOT/out"
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
KSU_DIR="$REPO/kernel-ksu"
NDK=/home/tim/Android/Sdk/ndk/29.0.14206865
OBJCOPY="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-objcopy"

# KernelSU manager signature: built from manager/ with the gxdh-manager
# keystore (/home/tim/exploit/keys/gxdh-manager.jks). Must match the APK
# installed on the device, or the kernel-released root is refused.
KSU_MANAGER_PACKAGE="${KSU_MANAGER_PACKAGE:-com.gxdh.kernelsu}"
KSU_EXPECTED_SIZE="${KSU_EXPECTED_SIZE:-0x35e}"
KSU_EXPECTED_HASH="${KSU_EXPECTED_HASH:-9097533fa9dfb7992485776a783ecea7d0421b9ed82ad9d30c0bebd4a5d5b1d9}"

echo "== clean module objects"
find "$KSU_DIR" -name '*.o' -o -name '*.cmd' -o -name '*.mod' -o -name '*.mod.c' \
     -o -name 'kernelsu.ko' -o -name 'Module.symvers' | xargs -r rm -f

echo "== build (no kernel CRC dump, modpost warn-only)"
mv "$OUT/Module.symvers" "$OUT/Module.symvers.bak"
trap 'mv "$OUT/Module.symvers.bak" "$OUT/Module.symvers" 2>/dev/null || true' EXIT

bash "$ROOT/gxdh-make.sh" \
  M="$KSU_DIR" \
  CONFIG_KSU=m CONFIG_KSU_S21_54=y \
  CONFIG_KSU_SAMSUNG_KDP=y CONFIG_KSU_SAMSUNG_RKP=y \
  CONFIG_KSU_SAMSUNG_DEFEX=y CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT=y \
  KSU_GIT_VERSION=2601 \
  KSU_MANAGER_PACKAGE="$KSU_MANAGER_PACKAGE" \
  KSU_EXPECTED_SIZE="$KSU_EXPECTED_SIZE" \
  KSU_EXPECTED_HASH="$KSU_EXPECTED_HASH" \
  KBUILD_MODPOST_WARN=1 \
  modules

echo "== force empty __versions (upstream artifact shape)"
: > /tmp/.kko-empty.sec
cp "$KSU_DIR/kernelsu.ko" "$KSU_DIR/kernelsu.full.ko"
"$OBJCOPY" --update-section __versions=/tmp/.kko-empty.sec \
           "$KSU_DIR/kernelsu.full.ko" "$KSU_DIR/kernelsu.ko"
rm -f "$KSU_DIR/kernelsu.full.ko"

echo "== install artifacts"
cp "$KSU_DIR/kernelsu.ko" "$REPO/app/src/main/assets/kko"
cp "$KSU_DIR/kernelsu.ko" "$REPO/app/src/main/jni/kko-kernelsu.ko"
ls -la "$REPO/app/src/main/assets/kko" "$REPO/app/src/main/jni/kko-kernelsu.ko"
strings "$KSU_DIR/kernelsu.ko" | grep -m1 vermagic
echo "OK: kernelsu.ko (GXDH, dpolicy)"

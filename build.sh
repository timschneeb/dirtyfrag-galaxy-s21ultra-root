#!/bin/sh

set -eu
cd "$(dirname "$0")"

# kko-kernelsu.ko is a build artifact (scripts/build-kko-gxdh.sh); seed it
# from the shipped asset so a fresh checkout builds self-contained.
[ -f app/src/main/jni/kko-kernelsu.ko ] || \
    cp app/src/main/assets/kko app/src/main/jni/kko-kernelsu.ko

./gradlew :app:assembleRelease
cp app/build/outputs/apk/release/dirtyfrag.apk ./dirtyfrag.apk
ls -l ./dirtyfrag.apk
echo "OK: ./dirtyfrag.apk"

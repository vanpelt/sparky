#!/bin/bash
# Builds libssh2 and Mbed TLS for iPhone from their official releases into deps/. Run once on a Mac
# (needs cmake). From RemoteCam's build-deps.sh (RemingtonWilcox/RemoteCam, MIT), without ONNX Runtime.
# SIMULATOR=1 builds them for the iOS Simulator into deps/sim instead, to run the UI there.
set -e
MBEDTLS=3.6.7
LIBSSH2=1.11.1
ROOT="$(cd "$(dirname "$0")" && pwd)/deps"
if [ -n "$SIMULATOR" ]; then SDK=iphonesimulator OUT=sim; else SDK=iphoneos OUT=ios; fi
mkdir -p "$ROOT/src"
cd "$ROOT/src"
curl -fsSL -o mbedtls.tar.bz2 "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$MBEDTLS/mbedtls-$MBEDTLS.tar.bz2"
curl -fsSL -o libssh2.tar.gz "https://github.com/libssh2/libssh2/releases/download/libssh2-$LIBSSH2/libssh2-$LIBSSH2.tar.gz"
tar xjf mbedtls.tar.bz2
tar xzf libssh2.tar.gz
IOS=(-DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=$SDK -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=17.0
     -DCMAKE_BUILD_TYPE=Release "-DCMAKE_INSTALL_PREFIX=$ROOT/$OUT")
cmake -S "mbedtls-$MBEDTLS" -B build-mbedtls-$OUT "${IOS[@]}" -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF \
    -DUSE_SHARED_MBEDTLS_LIBRARY=OFF -DUSE_STATIC_MBEDTLS_LIBRARY=ON
cmake --build build-mbedtls-$OUT -j8 --target install
cmake -S "libssh2-$LIBSSH2" -B build-libssh2-$OUT "${IOS[@]}" "-DCMAKE_PREFIX_PATH=$ROOT/$OUT" -DCRYPTO_BACKEND=mbedTLS \
    -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON -DBUILD_EXAMPLES=OFF -DBUILD_TESTING=OFF -DENABLE_ZLIB_COMPRESSION=OFF \
    "-DMBEDTLS_INCLUDE_DIR=$ROOT/$OUT/include" "-DMBEDCRYPTO_LIBRARY=$ROOT/$OUT/lib/libmbedcrypto.a"
cmake --build build-libssh2-$OUT -j8 --target install
echo "Built libssh2 and Mbed TLS into $ROOT/$OUT"

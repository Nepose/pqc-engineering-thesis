#!/usr/bin/env bash
# Step A3: a second strongSwan 6.1.0 in its own prefix, with the ML-KEM XOF cost fixed.
# The stock install (/usr, /etc) is never touched. Build and test in pqc-base only.
#
# Why: with OpenSSL < 3.3 the openssl plugin re-runs EVP_DigestFinalXOF over all earlier
# output on each get_bytes() call, and ml_kem.c reads SHAKE-128 three bytes at a time, so
# ML-KEM matrix expansion is quadratic (notes/reports/strongswan-xof-variant.md).
#
# Usage (inside the VM, as root):
#   build-variant.sh --variant patch   [--prefix DIR] [--bench]
#   build-variant.sh --variant openssl [--prefix DIR] [--bench]
# Variants:
#   patch    stock system OpenSSL + patches/strongswan-6.1.0-ml-kem-xof-chunks.patch
#   openssl  unpatched strongSwan linked against OpenSSL 3.5.x built from a verified
#            tarball into <prefix>/openssl (private rpath; the system OpenSSL stays)
# Default prefix: /opt/strongswan-fix. Use another --prefix to keep both variants side by side.
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"
need_root

OPENSSL_VERSION="3.5.10"
# Official checksum, identical in the GitHub release asset and on www.openssl.org/source
# (both read 2026-12-13): openssl-3.5.10.tar.gz.sha256
OPENSSL_SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz"
PATCH="$LAB/provision/patches/strongswan-6.1.0-ml-kem-xof-chunks.patch"

variant="" prefix="/opt/strongswan-fix" bench=0
while [ $# -gt 0 ]; do
    case "$1" in
        --variant) variant="${2:?}"; shift 2 ;;
        --prefix)  prefix="${2:?}"; shift 2 ;;
        --bench)   bench=1; shift ;;
        *) die "unknown option $1 (see the header of this script)" ;;
    esac
done
case "$variant" in patch|openssl) ;; *) die "--variant patch|openssl is required" ;; esac
case "$prefix" in /usr|/usr/*|/etc|/|/opt) die "refusing prefix $prefix: it must not overlap the stock install" ;; esac
[ "$STRONGSWAN_VERSION" = "6.1.0" ] || [ "$variant" != patch ] || die "the patch is written for 6.1.0"
[ -n "$STRONGSWAN_SHA256" ] || die "STRONGSWAN_SHA256 is empty in lab.env"

info "Build dependencies"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends \
    build-essential pkg-config libssl-dev libsystemd-dev perl patch \
    curl ca-certificates bzip2

src=/usr/local/src
mkdir -p "$src"
fetch_verified() {  # url file sha256
    [ -f "$2" ] || curl -fL --retry 3 -o "$2" "$1"
    [ "$(sha256sum "$2" | cut -d' ' -f1)" = "$3" ] || die "checksum mismatch for $2"
}

ssl_flags=()
build_openssl=""
if [ "$variant" = openssl ]; then
    ossl_prefix="$prefix/openssl"
    fetch_verified "$OPENSSL_URL" "$src/openssl-$OPENSSL_VERSION.tar.gz" "$OPENSSL_SHA256"
    info "Building OpenSSL $OPENSSL_VERSION into $ossl_prefix"
    rm -rf "$src/openssl-$OPENSSL_VERSION"
    tar -xzf "$src/openssl-$OPENSSL_VERSION.tar.gz" -C "$src"
    ( cd "$src/openssl-$OPENSSL_VERSION"
      ./Configure --prefix="$ossl_prefix" --openssldir="$ossl_prefix/ssl" --libdir=lib \
          shared no-docs no-tests "-Wl,-rpath,$ossl_prefix/lib"
      nice make -j"$(nproc)"
      make install_sw install_ssldirs )
    export PKG_CONFIG_PATH="$ossl_prefix/lib/pkgconfig"
    ssl_flags=("CPPFLAGS=-I$ossl_prefix/include" "LDFLAGS=-L$ossl_prefix/lib -Wl,-rpath,$ossl_prefix/lib")
fi

tarball="$src/strongswan-$STRONGSWAN_VERSION.tar.bz2"
fetch_verified "$STRONGSWAN_URL" "$tarball" "$STRONGSWAN_SHA256"
build="$src/strongswan-fix-$variant"   # own tree: the stock build tree is left alone
info "Building strongSwan $STRONGSWAN_VERSION ($variant) into $prefix"
rm -rf "$build"; mkdir -p "$build"
tar -xjf "$tarball" -C "$build" --strip-components=1
cd "$build"
if [ "$variant" = patch ]; then
    patch -p1 --forward < "$PATCH"
fi
# Same flags as build-strongswan.sh. Only the paths differ, so nothing collides with
# the stock install: own sysconfdir, own pid/VICI directory, unit file inside the prefix.
configure_flags=(
    --prefix="$prefix"
    --sysconfdir="$prefix/etc"
    --with-piddir="$prefix/run"
    --with-systemdsystemunitdir="$prefix/lib/systemd/system"
    --enable-systemd
    --enable-swanctl
    --enable-vici
    --enable-openssl
    --enable-ml
    --enable-save-keys
    --enable-load-tester
)
./configure "${configure_flags[@]}" "${ssl_flags[@]}"
nice make -j"$(nproc)"
make install
install -d -m 755 "$prefix/run"

info "Recording build information in $prefix/build-info.txt"
{
    echo "date:       $(date -u +%FT%TZ)"
    echo "variant:    $variant"
    echo "strongswan: $STRONGSWAN_VERSION (sha256 $STRONGSWAN_SHA256)"
    [ "$variant" = patch ] && echo "patch:      $(basename "$PATCH") (sha256 $(sha256sum "$PATCH" | cut -d' ' -f1))"
    [ "$variant" = openssl ] && echo "openssl:    $OPENSSL_VERSION (sha256 $OPENSSL_SHA256)"
    echo "configure:  ${configure_flags[*]} ${ssl_flags[*]}"
    echo "libcrypto:  $(ldd "$prefix/lib/ipsec/plugins/libstrongswan-openssl.so" | awk '/libcrypto/ { print $3 }')"
} > "$prefix/build-info.txt"
cat "$prefix/build-info.txt"

if [ "$bench" = 1 ]; then
    info "dh_speed (2000 rounds x 5), plugins from $prefix"
    nice make -C scripts dh_speed
    for _ in 1 2 3 4 5; do
        ./scripts/dh_speed "random nonce openssl ml drbg kdf" 2000 curve25519 mlkem512 mlkem768 mlkem1024
    done
fi

cat <<EOF

Installed in $prefix. Start it by hand when the stock daemon is stopped, because both
use UDP 500/4500:
  systemctl stop strongswan
  cp /etc/strongswan.d/zz-pqc-lab.conf $prefix/etc/strongswan.d/
  cp -r /etc/swanctl/. $prefix/etc/swanctl/
  $prefix/libexec/ipsec/charon-systemd &   # VICI socket: $prefix/run/charon.vici
  $prefix/sbin/swanctl --uri unix://$prefix/run/charon.vici --load-all
EOF

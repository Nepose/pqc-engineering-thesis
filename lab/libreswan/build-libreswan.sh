#!/usr/bin/env bash
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"
. "$LAB/libreswan/versions.env"
need_root

info "strongSwan stays installed but does not run in this VM"
systemctl disable --now strongswan.service >/dev/null 2>&1 || true

info "Installing build dependencies"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends \
    build-essential pkg-config bison flex perl python3 zlib1g-dev patchelf \
    libevent-dev libcap-ng-dev libsystemd-dev openssl \
    curl ca-certificates iproute2 iperf3 tcpdump ethtool

src=/usr/local/src
mkdir -p "$src"
fetch_verified() {
    [ -f "$2" ] || curl -fL --retry 3 -o "$2" "$1"
    [ "$(sha256sum "$2" | cut -d' ' -f1)" = "$3" ] || die "checksum mismatch for $2"
}

nss_tar="$src/nss-$NSS_VERSION-with-nspr-$NSPR_VERSION.tar.gz"
fetch_verified "$NSS_URL" "$nss_tar" "$NSS_SHA256"
if [ "$(cat "$NSS_PREFIX/version" 2>/dev/null || true)" != "$NSS_VERSION" ]; then
    info "Building NSS $NSS_VERSION with NSPR $NSPR_VERSION into $NSS_PREFIX"
    rm -rf "$src/nss-$NSS_VERSION" "$NSS_PREFIX"
    tar -xzf "$nss_tar" -C "$src"
    ( cd "$src/nss-$NSS_VERSION/nss"
      env -u MAKEFLAGS -u MAKELEVEL make --no-print-directory nss_build_all \
          BUILD_OPT=1 USE_64=1 NSS_DISABLE_GTESTS=1 NSS_ENABLE_WERROR=0 )
    dist="$src/nss-$NSS_VERSION/dist"
    obj="$(ls -d "$dist"/Linux*.OBJ)"
    install -d "$NSS_PREFIX/bin" "$NSS_PREFIX/lib" "$NSS_PREFIX/include"
    cp -L "$obj"/lib/*.so "$NSS_PREFIX/lib/"
    cp -L "$obj"/bin/{certutil,crlutil,pk12util,modutil,bltest} "$NSS_PREFIX/bin/"
    cp -rL "$dist/public/nss" "$NSS_PREFIX/include/nss"
    cp -rL "$obj/include" "$NSS_PREFIX/include/nspr"
    for f in "$NSS_PREFIX"/lib/*.so "$NSS_PREFIX"/bin/*; do
        patchelf --force-rpath --set-rpath "$NSS_PREFIX/lib" "$f"
    done
    echo "$NSS_VERSION" > "$NSS_PREFIX/version"
fi

lsw_tar="$src/libreswan-$LIBRESWAN_VERSION.tar.gz"
fetch_verified "$LIBRESWAN_URL" "$lsw_tar" "$LIBRESWAN_SHA256"
info "Building Libreswan $LIBRESWAN_VERSION"
rm -rf "$src/libreswan-$LIBRESWAN_VERSION"
tar -xzf "$lsw_tar" -C "$src"
cd "$src/libreswan-$LIBRESWAN_VERSION"
make_flags=(
    PREFIX=/usr/local
    INITSYSTEM=systemd
    USE_ML_KEM_768=true
    USE_ML_KEM_1024=true
    USE_DNSSEC=false
    USE_LIBCURL=false
    USE_AUTHPAM=false
    USE_LINUX_AUDIT=false
    USE_SECCOMP=false
    "NSS_CFLAGS=-I$NSS_PREFIX/include/nss -I$NSS_PREFIX/include/nspr"
    "NSS_LDFLAGS=-L$NSS_PREFIX/lib -Wl,-rpath,$NSS_PREFIX/lib -lnss3"
    "NSS_BINDIR=$NSS_PREFIX/bin"
)
make -j"$(nproc)" "${make_flags[@]}" base
make "${make_flags[@]}" install-base
systemctl daemon-reload

install -d -m 755 "$LAB_STATE_DIR" "$LAB_LOG_DIR"
info "Recording build information in $LAB_STATE_DIR/build-info-libreswan.txt"
pluto="$(ls /usr/local/libexec/ipsec/pluto)"
{
    echo "date:       $(date -u +%FT%TZ)"
    echo "libreswan:  $LIBRESWAN_VERSION (sha256 $LIBRESWAN_SHA256)"
    echo "nss:        $NSS_VERSION, nspr $NSPR_VERSION (sha256 $NSS_SHA256)"
    echo "make:       ${make_flags[*]}"
    echo "os:         $(. /etc/os-release && echo "$PRETTY_NAME")"
    echo "kernel:     $(uname -r)"
    echo "--- pluto"
    /usr/local/sbin/ipsec --version
    ldd "$pluto" | grep -E 'nss|nspr|softokn'
    echo "--- binaries (sha256)"
    sha256sum "$pluto" /usr/local/libexec/ipsec/whack "$NSS_PREFIX"/lib/*.so
} > "$LAB_STATE_DIR/build-info-libreswan.txt"
cat "$LAB_STATE_DIR/build-info-libreswan.txt"

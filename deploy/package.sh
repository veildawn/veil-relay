#!/bin/sh
# Local build only: no downloads of toolchains, signing, tagging or publication.
set -eu
cd "$(dirname "$0")/.."
case "${1:-}" in
  x86_64-unknown-linux-musl|aarch64-unknown-linux-musl) package=veil-relay ;;
  x86_64-apple-darwin|aarch64-apple-darwin) package=veil-link ;;
  *) echo 'usage: deploy/package.sh {x86_64,aarch64}-{unknown-linux-musl,apple-darwin}' >&2; exit 2 ;;
esac
triple=$1
case "$package:$(uname -s)" in
  veil-link:Darwin|veil-relay:Linux) ;;
  *) echo 'Use a Mac for the sidecar, Linux for the relay.' >&2; exit 2 ;;
esac
version=$(cargo pkgid --locked --offline -p "$package")
version=${version##*@}
version=${version##*#}
out="dist/$package-$version-$triple"
if [ -e "$out" ] || [ -e "$out.sha256" ]; then
    echo "Refusing to overwrite $out or its checksum" >&2
    exit 1
fi
cargo build --locked --offline --release --target "$triple" -p "$package"
artifact="${CARGO_TARGET_DIR:-target}/$triple/release/$package"
if [ "$package" = veil-relay ]; then
    if ! file "$artifact" | grep -Eq 'statically linked|static-pie linked'; then
        echo 'Expected a static Linux binary' >&2
        exit 1
    fi
fi
mkdir -p dist
install -m 0755 "$artifact" "$out"
(
    cd dist
    name=${out##*/}
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$name" > "$name.sha256"
        sha256sum -c "$name.sha256"
    else
        shasum -a 256 "$name" > "$name.sha256"
        shasum -a 256 -c "$name.sha256"
    fi
)

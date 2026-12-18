#!/bin/sh
# 不安装编译器、访问网络或接触真实项目 target。
set -eu
unset CDPATH
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/veil-dev-test.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
export HOME="$work/user"
state="$HOME/Library/Caches/veil-relay-dev"
mkdir -p "$work/ws/scripts" "$work/ws/target" "$work/tools" \
    "$state/mbx-2.2.0/bin" "$state/blaze-0.20261203.1/.blaze/bin"
cp scripts/build-fast.sh "$work/ws/scripts/"
cd "$work/ws"
: >Cargo.lock
printf '#!/bin/sh\necho "Darwin arm64"\n' > "$work/tools/uname"
printf '#!/bin/sh\necho "vol 0 0 5000000"\n' > "$work/tools/df"
printf '#!/bin/sh\necho 1\n' > "$work/tools/sysctl"
cat > "$state/mbx-2.2.0/bin/mbx" <<'MOCK'
#!/bin/sh
set -eu
[ "$MBX_TARGET_KEEP" = "$(pwd -P)/target" ] && [ "$MBX_TARGET_VIEWS" = 0 ] || exit 4
[ "$CARGO_TARGET_DIR" = "$(pwd -P)/target" ] && [ "$CARGO_NET_OFFLINE" = true ] || exit 5
[ -z "${MBX_REMOTE_URL-}${MBX_REMOTE_TOKEN-}${RUSTC_WRAPPER-}" ] || exit 6
echo "$*"
MOCK
cat > "$state/blaze-0.20261203.1/.blaze/bin/blaze" <<'MOCK'
#!/bin/sh
set -eu
[ "$BLAZE_HOME" = "$HOME/.blaze" ] || exit 10
[ "$BLAZE_NO_LAN_PEER" = 1 ] || exit 11
[ "$BLAZE_STORE_MAX_BYTES" = 1073741824 ] || exit 7
[ -z "${BLAZE_REMOTE_CACHE-}${BLAZE_CACHE_TOKEN-}" ] || exit 8
echo "$*"
MOCK
chmod +x "$work/tools/"* "$state/mbx-2.2.0/bin/mbx" "$state/blaze-0.20261203.1/.blaze/bin/blaze"
export PATH="$work/tools:$PATH" MBX_REMOTE_URL=ignored MBX_REMOTE_TOKEN=ignored \
    BLAZE_REMOTE_CACHE=ignored BLAZE_CACHE_TOKEN=ignored RUSTC_WRAPPER=ignored
run() { sh scripts/build-fast.sh "$@"; }
reject() { if run "$@" >/dev/null 2>&1; then echo "Unexpected success: $*" >&2; exit 1; fi; }
[ "$(run check veil-link)" = 'check --offline -p veil-link' ]
[ "$(run verify)" = 'check --frozen' ]
[ "$(run build)" = 'build --frozen' ]
[ "$(run test veil-relay)" = 'test --frozen -p veil-relay' ]
reject build --release
reject test --config key
reject publish
reject setup bad
mv target kept
ln -s kept target
reject build
printf '#!/bin/sh\necho 0\n' > "$work/tools/sysctl"
reject check
reject setup blaze
printf '#!/bin/sh\necho 1\n' > "$work/tools/sysctl"
printf '#!/bin/sh\necho "vol 0 0 1000"\n' > "$work/tools/df"
reject check
echo "build-fast: OK"

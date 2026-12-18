#!/bin/sh
# Apple Silicon 本地开发专用。无需安装全局 shim，不参与 CI 或发布。
set -eu
umask 077
unset CDPATH
cd "$(dirname "$0")/.."
root=$(pwd -P)
state="$HOME/Library/Caches/veil-relay-dev"
mbx="$state/mbx-2.2.0"
blaze="$state/blaze-0.20261203.1/.blaze"

die() { echo "$*" >&2; exit 1; }
blaze_preflight() {
    # 这个发行包在启动时执行标量 UMIN；Apple Silicon 平台名不能证明有 FEAT_CSSC。
    if [ "$(sysctl -n hw.optional.arm.FEAT_CSSC 2>/dev/null || :)" = 0 ]; then
        die "Blaze 0.20261203.1 与本机 CPU 不兼容（缺少 FEAT_CSSC）。请用 verify 或原生 cargo check。"
    fi
}
usage() {
    echo "用法: $0 setup mbx|blaze  /  check|verify|build|test [包名]  /  size"
    echo "check: Blaze 离线检查；verify/build/test: MBX + Cargo --frozen，复用当前 target/。"
    echo "可选安装：setup mbx 需 4 GiB + 64 MiB，setup blaze 需 5 GiB。"
    echo "编译需预先备好依赖、Rust 与 protoc，至少 4 GiB 可用空间。"
}
case "${1:-}" in
    -h|--help|'') usage; exit 0 ;;
    setup|size|check|verify|build|test) mode=$1; shift ;;
    *) usage >&2; exit 2 ;;
esac
[ "$(uname -sm)" = 'Darwin arm64' ] || die "仅支持 macOS Apple Silicon"
[ -f Cargo.lock ] || die "请先准备项目的 Cargo.lock"
mkdir -p "$state"

# 这是启动前的余量检查，不是构建过程的硬配额。
space() {
    free=$(df -kP "$1" | awk 'END {print $4}')
    [ "$free" -ge "$2" ] || die "$1 的可用空间不足，暂不执行（需要 $(( $2 / 1024 )) MiB）。"
}

setup() (
    case "$1" in
        mbx)
            dest=$mbx
            url=https://github.com/jdx/mr-boxington/releases/download/v2.2.0/mbx-aarch64-apple-darwin.tar.gz
            digest=98e1015f18f6b90c27365f0721f6ded9af5def1dbe5cb07ee2c1f253002eef72
            need=4259840 ;; # 4 GiB + 64 MiB
        blaze)
            blaze_preflight
            dest=$blaze
            url=https://github.com/indexable-inc/blaze/releases/download/v0.20261203.1/blaze-v0.20261203.1-aarch64-apple-darwin.tar.xz
            digest=411745821a802ffecf76cb6803395199a07c8e457a41119f71f2903427e00492
            need=5242880 ;; # 4 GiB + 1 GiB
        *) die "setup 仅支持 mbx 或 blaze" ;;
    esac
    [ ! -x "$dest/bin/$1" ] || exit 0
    [ ! -e "$dest" ] || die "请先检查已有目录：$dest"
    space "$state" "$need"
    tmp=$(mktemp -d "$state/.setup.XXXXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    /usr/bin/curl -q -fsSL --proto '=https' --proto-redir '=https' "$url" -o "$tmp/archive"
    actual=$(/usr/bin/shasum -a 256 "$tmp/archive" | awk '{print $1}')
    [ "$actual" = "$digest" ] || die "$1 下载包校验失败"
    mkdir -p "$tmp/new/bin"
    if [ "$1" = mbx ]; then
        /usr/bin/tar -xof "$tmp/archive" -C "$tmp/new/bin" mbx LICENSE NOTICE
    else
        /usr/bin/tar -xof "$tmp/archive" -C "$tmp/new/bin" --strip-components 1
        mv "$tmp/new/bin/toolchain" "$tmp/new/toolchain"
    fi
    [ -x "$tmp/new/bin/$1" ] || die "压缩包结构与预期不符"
    mkdir -p "$(dirname "$dest")"
    mv "$tmp/new" "$dest"
)

case "$mode" in
    setup) [ "$#" = 1 ] || die "请指定 mbx 或 blaze"; setup "$1"; exit 0 ;;
    size)
        for dir in "$mbx/bin" "$blaze/bin" "$blaze/toolchain" "$blaze/store" "$blaze/sources" "$state/mbx-cache" .blaze target; do
            [ ! -d "$dir" ] || du -sh "$dir"
        done
        echo '合计（同一硬链接只统计一次，不包含 Cargo 的公共依赖库）：'
        set -- "$state"
        [ ! -d target ] || set -- "$@" target
        [ ! -d .blaze ] || set -- "$@" .blaze
        du -sch "$@"
        exit 0 ;;
esac
[ "$#" -le 1 ] || die "只能指定一个工作区包"
if [ "$#" = 1 ]; then
    case "$1" in ''|-*|*[!a-zA-Z0-9_-]*) die "无效包名" ;; esac
    set -- -p "$1"
fi
if [ "$mode" = check ]; then
    blaze_preflight
    [ ! -L .blaze ] || die "不接管已有的 .blaze 符号链接"
    [ -x "$blaze/bin/blaze" ] || die "先运行 $0 setup blaze"
else
    [ -x "$mbx/bin/mbx" ] || die "先运行 $0 setup mbx"
    case "$root" in *,*) die "路径中含逗号，无法安全配置 MBX_TARGET_KEEP" ;; esac
    [ ! -L target ] || die "target 是符号链接，不接管用户目标目录"
fi
space "$state" 4194304
space "$root" 4194304
mkdir -p "$state/home" "$state/config"
cargo_home=${CARGO_HOME:-$HOME/.cargo}

# 仅带入本机构建依赖和工具链，不继承 shim、远程缓存、密钥或发布参数。
build_home="$state/home"
local_run() {
    exec /usr/bin/env -i HOME="$build_home" XDG_CONFIG_HOME="$state/config" \
        PATH="$cargo_home/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
        CARGO_HOME="$cargo_home" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
        RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true CARGO_CACHE_AUTO_CLEAN_FREQUENCY=never "$@"
}

# Blaze 使用自带的 nightly，不能替代稳定版 Rust 的最终检查或发布。
if [ "$mode" = check ]; then
    build_home=${blaze%/.blaze}
    local_run BLAZE_HOME="$blaze" BLAZE_NO_LAN_PEER=1 BLAZE_STORE_MAX_BYTES=1073741824 \
        "$blaze/bin/blaze" check --offline "$@"
fi
[ "$mode" != verify ] || mode=check

# 明确保留 Cargo 目录所有权，GC 只管理开发缓存；两个工具使用不同的存储。
local_run CARGO_TARGET_DIR="$root/target" MBX_CACHE_DIR="$state/mbx-cache" \
    MBX_TARGET_VIEWS=0 MBX_TARGET_KEEP="$root/target" MBX_TARGET_MAX_AGE=none \
    MBX_TARGET_MAX_EXECUTABLE_BUILDS=none MBX_TARGET_PRUNE_OUTDATED_DEPENDENCIES=0 \
    MBX_GC_MAX_TOTAL_SIZE=512MiB MBX_GC_INCREMENTAL_MAX_SIZE=96MiB \
    MBX_GC_STORE_RESERVE_SIZE=64MiB MBX_GC_MIN_FREE_SIZE=3GiB \
    MBX_GC_MAX_GROWTH_SIZE=64MiB MBX_GC_INTERVAL=15m MBX_SHARED_INCREMENTAL=0 \
    MBX_SCHEDULER=0 MBX_BLAZE=0 MBX_SAVINGS=off MBX_EVENTS=0 \
    "$mbx/bin/mbx" "$mode" --frozen "$@"

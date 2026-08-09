#!/usr/bin/env bash

set -euo pipefail

readonly BASELINE_REVISION="0d36196d30ccc611c9409be854d24bda9dc1c863"
readonly RELEASE_TAG="6.8.0-embyhub.2"
readonly RELEASE_REMOTE="https://github.com/wddclass/AetherEngine.git"
readonly FFMPEG_URL="https://github.com/wddclass/FFmpegBuild"
readonly FFMPEG_VERSION="2.4.0-embyhub.1"
readonly FFMPEG_REVISION="a0fabf3a91a9b31d17138985848d2485e77337f5"

VERIFY_TAG="${EMBYHUB_M35A_VERIFY_TAG:-0}"
CHECKS_ONLY="${EMBYHUB_M35A_CHECKS_ONLY:-0}"

usage() {
    cat <<'EOF'
用法：verify-embyhub-m35a.sh [--pre-tag|--verify-tag] [--checks-only]

  --pre-tag      跳过 tag 与远端检查（默认）
  --verify-tag   验证本地注解 tag 及固定远端 tag
  --checks-only  只运行静态合同与差异检查，不运行 Swift 测试和构建

也可设置 EMBYHUB_M35A_VERIFY_TAG=1 或 EMBYHUB_M35A_CHECKS_ONLY=1。
EOF
}

fail() {
    printf '[M3.5a] 失败：%s\n' "$1" >&2
    exit 1
}

status() {
    printf '[M3.5a] %s\n' "$1"
}

case "$VERIFY_TAG" in
    0|1) ;;
    *) fail "EMBYHUB_M35A_VERIFY_TAG 只能为 0 或 1" ;;
esac

case "$CHECKS_ONLY" in
    0|1) ;;
    *) fail "EMBYHUB_M35A_CHECKS_ONLY 只能为 0 或 1" ;;
esac

while (($# > 0)); do
    case "$1" in
        --pre-tag)
            VERIFY_TAG=0
            ;;
        --verify-tag)
            VERIFY_TAG=1
            ;;
        --checks-only)
            CHECKS_ONLY=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            fail "存在未知参数"
            ;;
    esac
    shift
done

SOURCE_PATH="${BASH_SOURCE[0]}"
while [[ -h "$SOURCE_PATH" ]]; do
    SOURCE_DIR="$(cd -P -- "$(dirname -- "$SOURCE_PATH")" && pwd)"
    SOURCE_PATH="$(readlink -- "$SOURCE_PATH")"
    if [[ "$SOURCE_PATH" != /* ]]; then
        SOURCE_PATH="$SOURCE_DIR/$SOURCE_PATH"
    fi
done
SCRIPT_DIR="$(cd -P -- "$(dirname -- "$SOURCE_PATH")" && pwd)"
REPO_ROOT="$(cd -P -- "$SCRIPT_DIR/.." && pwd)"

command -v git >/dev/null 2>&1 || fail "缺少 git"
command -v python3 >/dev/null 2>&1 || fail "缺少 python3"

ACTUAL_ROOT="$(git -C "$REPO_ROOT" rev-parse --show-toplevel 2>/dev/null)" || fail "脚本不在 Git 仓库内"
ACTUAL_ROOT="$(cd -P -- "$ACTUAL_ROOT" && pwd)"
[[ "$ACTUAL_ROOT" == "$REPO_ROOT" ]] || fail "脚本解析出的仓库根目录不一致"

ISOLATION_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/aether-m35a.XXXXXX")" || fail "无法创建隔离目录"
[[ -n "$ISOLATION_ROOT" && -d "$ISOLATION_ROOT" ]] || fail "隔离目录无效"

cleanup() {
    local exit_status=$?
    trap - EXIT HUP INT TERM
    if [[ -n "${ISOLATION_ROOT:-}" && -d "$ISOLATION_ROOT" ]]; then
        rm -rf -- "$ISOLATION_ROOT"
    fi
    exit "$exit_status"
}
trap cleanup EXIT HUP INT TERM

readonly CACHE_PATH="$ISOLATION_ROOT/cache/swiftpm"
readonly CONFIG_PATH="$ISOLATION_ROOT/config/swiftpm"
readonly SECURITY_PATH="$ISOLATION_ROOT/security/swiftpm"
readonly SCRATCH_PATH="$ISOLATION_ROOT/scratch"
readonly MODULE_CACHE_PATH="$ISOLATION_ROOT/module-cache"
readonly LOG_PATH="$ISOLATION_ROOT/logs"
readonly CHANGED_TRACKED_PATHS="$ISOLATION_ROOT/changed-tracked"
readonly CHANGED_UNTRACKED_PATHS="$ISOLATION_ROOT/changed-untracked"

mkdir -p \
    "$CACHE_PATH" \
    "$CONFIG_PATH" \
    "$SECURITY_PATH" \
    "$SCRATCH_PATH/test" \
    "$SCRATCH_PATH/ios-device" \
    "$SCRATCH_PATH/ios-simulator" \
    "$MODULE_CACHE_PATH/clang" \
    "$MODULE_CACHE_PATH/swift" \
    "$MODULE_CACHE_PATH/swiftpm" \
    "$LOG_PATH"

export XDG_CACHE_HOME="$ISOLATION_ROOT/cache/xdg"
export XDG_CONFIG_HOME="$ISOLATION_ROOT/config/xdg"
export XDG_DATA_HOME="$ISOLATION_ROOT/config/xdg-data"
export XDG_STATE_HOME="$ISOLATION_ROOT/config/xdg-state"
export CLANG_MODULE_CACHE_PATH="$MODULE_CACHE_PATH/clang"
export SWIFT_MODULECACHE_PATH="$MODULE_CACHE_PATH/swift"
export SWIFTPM_MODULECACHE_OVERRIDE="$MODULE_CACHE_PATH/swiftpm"

status "检查基线、Manifest 与差异白名单"

git -C "$REPO_ROOT" cat-file -e "$BASELINE_REVISION^{commit}" 2>/dev/null || fail "固定基线提交不存在"
git -C "$REPO_ROOT" merge-base --is-ancestor "$BASELINE_REVISION" HEAD >/dev/null 2>&1 || fail "固定基线不是 HEAD 的祖先"

git -C "$REPO_ROOT" diff --quiet "$BASELINE_REVISION" -- Package.swift Package.resolved || \
    fail "Package.swift 或 Package.resolved 相对固定基线发生变化"

python3 - "$REPO_ROOT/Package.swift" "$REPO_ROOT/Package.resolved" \
    "$FFMPEG_URL" "$FFMPEG_VERSION" "$FFMPEG_REVISION" \
    2>"$LOG_PATH/manifest-contract.log" <<'PY' || \
    fail "iOS floor 或 FFmpegBuild 固定合同不匹配"
import json
import pathlib
import re
import sys

manifest_path, resolved_path, expected_url, expected_version, expected_revision = sys.argv[1:]
manifest = pathlib.Path(manifest_path).read_text(encoding="utf-8")

ios_floor = re.findall(r"\.iOS\s*\(\s*\.v17\s*\)\s*,", manifest)
ffmpeg_dependency = re.findall(
    r"\.package\s*\(\s*url:\s*\"([^\"]+)\"\s*,\s*exact:\s*\"([^\"]+)\"\s*\)",
    manifest,
)
if len(ios_floor) != 1 or ffmpeg_dependency != [(expected_url, expected_version)]:
    raise SystemExit(1)

resolved = json.loads(pathlib.Path(resolved_path).read_text(encoding="utf-8"))
pins = [pin for pin in resolved.get("pins", []) if pin.get("identity", "").lower() == "ffmpegbuild"]
if len(pins) != 1:
    raise SystemExit(1)
pin = pins[0]
state = pin.get("state", {})
if (
    pin.get("kind") != "remoteSourceControl"
    or pin.get("location") != expected_url
    or state.get("version") != expected_version
    or state.get("revision") != expected_revision
):
    raise SystemExit(1)
PY

git -C "$REPO_ROOT" diff --name-only --no-renames -z "$BASELINE_REVISION" -- >"$CHANGED_TRACKED_PATHS" || \
    fail "无法读取相对基线的已跟踪差异"
git -C "$REPO_ROOT" ls-files --others --exclude-standard -z >"$CHANGED_UNTRACKED_PATHS" || \
    fail "无法读取未跟踪文件"

check_changed_path() {
    local path="$1"
    local lower_path
    lower_path="$(printf '%s' "$path" | tr '[:upper:]' '[:lower:]')"

    case "$path" in
        Package.swift|Package.resolved|*/Package.swift|*/Package.resolved)
            fail "Package Manifest 或锁文件发生变化"
            ;;
    esac

    case "/$lower_path/" in
        */license/*|*/license.*/*|*/notice/*|*/notice.*/*)
            fail "许可证或 NOTICE 文件发生变化"
            ;;
        */artifact/*|*/artifacts/*|*.artifactbundle*|*.xcframework*)
            fail "Artifact 或 XCFramework 发生变化"
            ;;
    esac

    case "$path" in
        Sources/AetherEngine/AetherEngine.swift|\
        Sources/AetherEngine/Diagnostics/EngineLog.swift|\
        Sources/AetherEngine/Demuxer/RedirectHeaderPolicy.swift|\
        Sources/AetherEngine/Demuxer/AVIOReader.swift|\
        Sources/AetherEngine/IO/HTTPDiscIOReader.swift|\
        Sources/AetherEngine/IO/HLSIngest/HLSLiveIngestReader.swift|\
        Sources/AetherEngine/IO/HLSIngest/HLSVODIngestReader.swift|\
        Sources/AetherEngine/IO/HLSIngest/HLSCarriageProbe.swift|\
        Sources/AetherEngine/Audio/Tap/AudioTapHLSFetcher.swift|\
        Sources/AetherEngine/AetherEngine+AudioTap.swift|\
        Sources/AetherEngine/Native/NativeAVPlayerHost.swift|\
        Sources/AetherEngine/Audio/AudioAVPlayerHost.swift)
            [[ -f "$REPO_ROOT/$path" ]] || fail "白名单生产源码被删除或不再是普通文件"
            ;;
        Sources/*)
            fail "生产源码差异超出 M3.5a 白名单"
            ;;
    esac
}

while IFS= read -r -d '' changed_path; do
    check_changed_path "$changed_path"
done <"$CHANGED_TRACKED_PATHS"

while IFS= read -r -d '' changed_path; do
    check_changed_path "$changed_path"
done <"$CHANGED_UNTRACKED_PATHS"

status "通过：基线、供应链固定值与生产源码白名单"

if [[ "$VERIFY_TAG" == "1" ]]; then
    status "检查本地注解 tag 与固定远端"
    [[ -z "$(git -C "$REPO_ROOT" status --porcelain=v1 --untracked-files=all)" ]] || \
        fail "tag 验证模式要求工作树完全干净"

    LOCAL_TAG_OBJECT="$(git -C "$REPO_ROOT" rev-parse --verify "refs/tags/$RELEASE_TAG" 2>/dev/null)" || \
        fail "本地发布 tag 不存在"
    [[ "$(git -C "$REPO_ROOT" cat-file -t "$LOCAL_TAG_OBJECT" 2>/dev/null)" == "tag" ]] || \
        fail "本地发布 tag 不是 annotated tag"

    HEAD_REVISION="$(git -C "$REPO_ROOT" rev-parse HEAD)"
    LOCAL_PEELED_REVISION="$(git -C "$REPO_ROOT" rev-parse --verify "$RELEASE_TAG^{}" 2>/dev/null)" || \
        fail "无法解引用本地发布 tag"
    [[ "$LOCAL_PEELED_REVISION" == "$HEAD_REVISION" ]] || fail "本地发布 tag 未指向 HEAD"

    REMOTE_TAGS_FILE="$ISOLATION_ROOT/remote-tags"
    git ls-remote --tags "$RELEASE_REMOTE" \
        "refs/tags/$RELEASE_TAG" "refs/tags/$RELEASE_TAG^{}" \
        >"$REMOTE_TAGS_FILE" 2>"$LOG_PATH/remote-tag.log" || \
        fail "固定远端 tag 查询失败；原始输出已隔离且不会显示"

    REMOTE_TAG_OBJECT=""
    REMOTE_PEELED_REVISION=""
    REMOTE_TAG_COUNT=0
    REMOTE_PEELED_COUNT=0
    while IFS=$'\t' read -r remote_object remote_ref; do
        case "$remote_ref" in
            "refs/tags/$RELEASE_TAG")
                REMOTE_TAG_OBJECT="$remote_object"
                REMOTE_TAG_COUNT=$((REMOTE_TAG_COUNT + 1))
                ;;
            "refs/tags/$RELEASE_TAG^{}")
                REMOTE_PEELED_REVISION="$remote_object"
                REMOTE_PEELED_COUNT=$((REMOTE_PEELED_COUNT + 1))
                ;;
            *)
                fail "固定远端返回了非预期 tag 引用"
                ;;
        esac
    done <"$REMOTE_TAGS_FILE"

    [[ "$REMOTE_TAG_COUNT" -eq 1 && "$REMOTE_PEELED_COUNT" -eq 1 ]] || \
        fail "固定远端缺少唯一的注解 tag 或 peeled revision"
    [[ "$REMOTE_TAG_OBJECT" == "$LOCAL_TAG_OBJECT" ]] || fail "远端 tag 对象与本地不一致"
    [[ "$REMOTE_PEELED_REVISION" == "$LOCAL_PEELED_REVISION" ]] || fail "远端 peeled revision 与本地不一致"
    status "通过：本地与远端注解 tag 逐字一致"
else
    status "跳过：pre-tag 模式未检查 tag 与远端"
fi

if [[ "$CHECKS_ONLY" == "1" ]]; then
    status "完成：checks-only 模式未运行 Swift 测试和 iOS 构建"
    exit 0
fi

command -v xcrun >/dev/null 2>&1 || fail "缺少 xcrun"
SWIFT_BIN="$(xcrun --find swift 2>/dev/null)" || fail "无法从当前 Xcode 工具链定位 swift"
DEVICE_SDK="$(xcrun --sdk iphoneos --show-sdk-path 2>/dev/null)" || fail "无法定位 iphoneos SDK"
SIMULATOR_SDK="$(xcrun --sdk iphonesimulator --show-sdk-path 2>/dev/null)" || fail "无法定位 iphonesimulator SDK"
[[ -x "$SWIFT_BIN" && -d "$DEVICE_SDK" && -d "$SIMULATOR_SDK" ]] || fail "Xcode 工具链或 SDK 路径无效"

COMMON_SWIFTPM_ARGUMENTS=(
    --package-path "$REPO_ROOT"
    --cache-path "$CACHE_PATH"
    --config-path "$CONFIG_PATH"
    --security-path "$SECURITY_PATH"
    --manifest-cache local
    --only-use-versions-from-resolved-file
    --skip-update
    --disable-sandbox
    --disable-keychain
    --disable-netrc
)

run_logged() {
    local phase_name="$1"
    local log_file="$2"
    shift 2
    status "运行：$phase_name"
    if ! "$@" >"$log_file" 2>&1; then
        fail "$phase_name 未通过；原始输出已隔离且不会显示"
    fi
    status "通过：$phase_name"
}

run_logged \
    "resolved-only 完整 swift test" \
    "$LOG_PATH/swift-test.log" \
    "$SWIFT_BIN" test \
    "${COMMON_SWIFTPM_ARGUMENTS[@]}" \
    --scratch-path "$SCRATCH_PATH/test" \
    -Xswiftc -module-cache-path \
    -Xswiftc "$MODULE_CACHE_PATH/swift"

build_ios_target() {
    local phase_name="$1"
    local triple="$2"
    local sdk_path="$3"
    local scratch_path="$4"
    local log_file="$5"

    run_logged \
        "$phase_name" \
        "$log_file" \
        "$SWIFT_BIN" build \
        "${COMMON_SWIFTPM_ARGUMENTS[@]}" \
        --scratch-path "$scratch_path" \
        --target AetherEngine \
        --triple "$triple" \
        --sdk "$sdk_path" \
        -Xswiftc -sdk \
        -Xswiftc "$sdk_path" \
        -Xswiftc -module-cache-path \
        -Xswiftc "$MODULE_CACHE_PATH/swift" \
        -Xcc -target \
        -Xcc "$triple" \
        -Xcc -isysroot \
        -Xcc "$sdk_path" \
        -Xcc "-fmodules-cache-path=$MODULE_CACHE_PATH/clang"
}

build_ios_target \
    "AetherEngine iOS arm64 device 编译" \
    "arm64-apple-ios17.0" \
    "$DEVICE_SDK" \
    "$SCRATCH_PATH/ios-device" \
    "$LOG_PATH/ios-device.log"

build_ios_target \
    "AetherEngine iOS arm64 Simulator 编译" \
    "arm64-apple-ios17.0-simulator" \
    "$SIMULATOR_SDK" \
    "$SCRATCH_PATH/ios-simulator" \
    "$LOG_PATH/ios-simulator.log"

status "完成：M3.5a 固定隔离验证全部通过"

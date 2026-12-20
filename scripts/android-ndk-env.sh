#!/usr/bin/env bash
# Print KEY=VALUE lines that let Cargo cross-compile meshmsg for Termux
# (aarch64-linux-android). In GitHub Actions append them to "$GITHUB_ENV";
# locally run:  export $(scripts/android-ndk-env.sh)
#
# The NDK is taken from ANDROID_NDK_HOME, or from the pinned revision under
# ANDROID_HOME (installed with sdkmanager when absent). Any other revision fails.
set -euo pipefail

readonly NDK_REVISION="27.3.13750724" # r27d (LTS)
# iroh-blobs links syncfs(), which bionic only exports from API 28 (Android 9).
readonly API_LEVEL=28
readonly TARGET="aarch64-linux-android"

fail() {
  printf 'android-ndk-env: %s\n' "$*" >&2
  exit 1
}

ndk=${ANDROID_NDK_HOME:-}
if [[ -z "${ndk}" ]]; then
  sdk=${ANDROID_HOME:-}
  [[ -n "${sdk}" ]] || fail "set ANDROID_NDK_HOME to NDK ${NDK_REVISION}, or ANDROID_HOME to an Android SDK"
  ndk="${sdk}/ndk/${NDK_REVISION}"
  if [[ ! -d "${ndk}" ]]; then
    "${sdk}/cmdline-tools/latest/bin/sdkmanager" --install "ndk;${NDK_REVISION}" >&2 \
      || fail "could not install NDK ${NDK_REVISION} with sdkmanager"
  fi
fi
grep -qx "Pkg.Revision = ${NDK_REVISION}" "${ndk}/source.properties" 2>/dev/null \
  || fail "${ndk} is not Android NDK revision ${NDK_REVISION}"

bin="${ndk}/toolchains/llvm/prebuilt/linux-x86_64/bin"
clang="${bin}/${TARGET}${API_LEVEL}-clang"
[[ -x "${clang}" && -x "${bin}/llvm-ar" ]] || fail "NDK toolchain is incomplete: ${bin}"
[[ "${clang}" != *[[:space:]]* ]] || fail "NDK path must not contain whitespace: ${ndk}"

printf 'CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=%s\n' "${clang}"
printf 'CC_aarch64_linux_android=%s\n' "${clang}"
printf 'AR_aarch64_linux_android=%s\n' "${bin}/llvm-ar"
# Newer devices use 16 KiB pages and refuse 4 KiB-aligned segments, which NDK
# r27 still emits by default. 16 KiB alignment also loads on 4 KiB kernels.
printf 'CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS=%s\n' "-Clink-arg=-Wl,-z,max-page-size=16384"

#!/usr/bin/env bash
set -euo pipefail

BIN=${1:-target/debug/meshmsg}
BIN=$(realpath "$BIN")
ROOT=$(mktemp -d "${TMPDIR:-/tmp}/meshmsg-installer.XXXXXX")
trap 'rm -rf "$ROOT"' EXIT
TAG="v$($BIN --version | awk '{print $2}')"
TARGET=x86_64-unknown-linux-musl
NAME="meshmsg-${TAG}-${TARGET}"
ARCHIVE="${NAME}.tar.gz"
mkdir -p "$ROOT/fixture/$NAME/docs" "$ROOT/mock-bin" "$ROOT/install"
install -m 0755 "$BIN" "$ROOT/fixture/$NAME/meshmsg"
install -m 0644 README.md LICENSE-MIT LICENSE-APACHE "$ROOT/fixture/$NAME/"
cp -R docs/. "$ROOT/fixture/$NAME/docs/"
tar -C "$ROOT/fixture" -czf "$ROOT/fixture/$ARCHIVE" "$NAME"
(cd "$ROOT/fixture" && sha256sum "$ARCHIVE" >SHA256SUMS)

cat >"$ROOT/mock-bin/curl" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
output=
url=
while (($#)); do
  case "$1" in
    --output) output=$2; shift 2 ;;
    --write-out) shift 2 ;;
    --proto|--retry) shift 2 ;;
    --tlsv1.2|--fail|--silent|--show-error|--location) shift ;;
    *) url=$1; shift ;;
  esac
done
if [[ $url == */latest ]]; then
  printf '%s/download/%s\n' "${MESHMSG_TEST_RELEASES_URL:?}" "${MESHMSG_TEST_TAG:?}"
else
  cp "${MESHMSG_TEST_FIXTURE:?}/${url##*/}" "$output"
fi
MOCK
chmod +x "$ROOT/mock-bin/curl"

run_installer() {
  PATH="$ROOT/mock-bin:$PATH" \
  MESHMSG_TEST_RELEASES_URL=https://fixture.invalid/releases \
  MESHMSG_TEST_TAG="$TAG" MESHMSG_TEST_FIXTURE="$ROOT/fixture" \
  MESHMSG_INSTALL_DIR="$ROOT/install" bash install.sh
}
run_installer
[[ $($ROOT/install/meshmsg --version) == "meshmsg ${TAG#v}" ]]

# A generated archive with a checksum list that does not authenticate its exact
# expected name must fail without replacing the installed binary.
cp "$ROOT/fixture/SHA256SUMS" "$ROOT/fixture/SHA256SUMS.good"
printf '%064d  wrong.tar.gz\n' 0 >"$ROOT/fixture/SHA256SUMS"
if run_installer >"$ROOT/bad.out" 2>"$ROOT/bad.err"; then
  echo "installer accepted a checksum list without its archive" >&2
  exit 1
fi
cmp "$BIN" "$ROOT/install/meshmsg"
mv "$ROOT/fixture/SHA256SUMS.good" "$ROOT/fixture/SHA256SUMS"

# Termux: a Linux kernel whose `uname -o` is Android selects the bionic archive,
# installs into $PREFIX/bin by default, and refuses devices older than API 28.
ANDROID_NAME="meshmsg-${TAG}-aarch64-linux-android"
mkdir -p "$ROOT/android/bin" "$ROOT/android-mock" "$ROOT/prefix/bin"
cp -R "$ROOT/fixture/$NAME" "$ROOT/fixture/$ANDROID_NAME"
tar -C "$ROOT/fixture" -czf "$ROOT/fixture/$ANDROID_NAME.tar.gz" "$ANDROID_NAME"
(cd "$ROOT/fixture" && sha256sum "$ARCHIVE" "$ANDROID_NAME.tar.gz" >SHA256SUMS)
cat >"$ROOT/android-mock/uname" <<'MOCK'
#!/usr/bin/env bash
case "${1:-}" in
  -s) echo Linux ;;
  -o) echo Android ;;
  -m) echo "${MESHMSG_TEST_MACHINE:-aarch64}" ;;
  *) exit 1 ;;
esac
MOCK
cat >"$ROOT/android-mock/getprop" <<'MOCK'
#!/usr/bin/env bash
echo "${MESHMSG_TEST_API_LEVEL:-34}"
MOCK
chmod +x "$ROOT/android-mock/uname" "$ROOT/android-mock/getprop"
run_android_installer() {
  PATH="$ROOT/android-mock:$ROOT/mock-bin:$PATH" PREFIX="$ROOT/prefix" \
  MESHMSG_TEST_RELEASES_URL=https://fixture.invalid/releases \
  MESHMSG_TEST_TAG="$TAG" MESHMSG_TEST_FIXTURE="$ROOT/fixture" \
  env -u MESHMSG_INSTALL_DIR bash install.sh
}
# Only the Android archive can satisfy this run: hide the musl one.
mv "$ROOT/fixture/$ARCHIVE" "$ROOT/fixture/$ARCHIVE.held"
run_android_installer
cmp "$BIN" "$ROOT/prefix/bin/meshmsg"
rm "$ROOT/prefix/bin/meshmsg"
if MESHMSG_TEST_API_LEVEL=27 run_android_installer >"$ROOT/old.out" 2>"$ROOT/old.err"; then
  echo "installer accepted an Android release older than API level 28" >&2
  exit 1
fi
grep -q "API level 28" "$ROOT/old.err"
if MESHMSG_TEST_MACHINE=armv7l run_android_installer >"$ROOT/arm.out" 2>"$ROOT/arm.err"; then
  echo "installer accepted an unsupported Android architecture" >&2
  exit 1
fi
[[ ! -e "$ROOT/prefix/bin/meshmsg" ]]
mv "$ROOT/fixture/$ARCHIVE.held" "$ROOT/fixture/$ARCHIVE"

echo "installer integration: ok"

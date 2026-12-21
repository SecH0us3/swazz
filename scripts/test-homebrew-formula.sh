#!/usr/bin/env bash
# Copyright (c) 2026 Swazz Authors
# This file is part of Swazz
# Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
# See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UPDATER="${ROOT_DIR}/scripts/update-homebrew-formula.sh"
RELEASE_YML="${ROOT_DIR}/.github/workflows/release.yml"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print $1}'
  else
    echo "Error: neither sha256sum nor shasum is available." >&2
    exit 1
  fi
}

assert_exit_2_no_files() {
  local desc="$1"
  local out_dir="$2"
  shift 2

  set +e
  "$@" >/dev/null 2>&1
  local rc=$?
  set -e

  if [ "${rc}" -ne 2 ]; then
    echo "FAIL (${desc}): expected exit code 2, got ${rc}" >&2
    exit 1
  fi
  if [ -n "$(find "${out_dir}" -mindepth 1 -print -quit)" ]; then
    echo "FAIL (${desc}): unexpected files created in ${out_dir}" >&2
    exit 1
  fi
}

# 1. Valid SHA256SUMS.txt + --expected-sums-sha256 -> generates Formula/swazz.rb
VALID_OUT="${TMP_ROOT}/valid"
mkdir -p "${VALID_OUT}"
SUMS_VALID="${TMP_ROOT}/SHA256SUMS.valid.txt"

SHA_DARWIN_ARM64="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SHA_DARWIN_AMD64="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
SHA_LINUX_AMD64="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
SHA_LINUX_ARM64="dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

cat > "${SUMS_VALID}" <<EOF
${SHA_DARWIN_ARM64}  swazz-v1.3.0-darwin-arm64.tar.gz
${SHA_DARWIN_AMD64}  swazz-v1.3.0-darwin-amd64.tar.gz
${SHA_LINUX_AMD64}  swazz-v1.3.0-linux-amd64.tar.gz
${SHA_LINUX_ARM64}  swazz-v1.3.0-linux-arm64.tar.gz
eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee  swazz-engine-linux-amd64
EOF

EXPECTED_SUMS_HASH="$(compute_sha256 "${SUMS_VALID}")"

bash "${UPDATER}" \
  --out-dir "${VALID_OUT}" \
  --sums-file "${SUMS_VALID}" \
  --expected-sums-sha256 "${EXPECTED_SUMS_HASH}" \
  "v1.3.0"

FORMULA="${VALID_OUT}/Formula/swazz.rb"
[ -f "${FORMULA}" ] || { echo "FAIL: Formula/swazz.rb was not created" >&2; exit 1; }
ruby -c "${FORMULA}" >/dev/null

for arch in darwin-arm64 darwin-amd64 linux-amd64 linux-arm64; do
  grep -qF "https://github.com/SecH0us3/swazz/releases/download/v1.3.0/swazz-v1.3.0-${arch}.tar.gz" "${FORMULA}" || {
    echo "FAIL: missing URL for ${arch}" >&2
    exit 1
  }
done

for sha in "${SHA_DARWIN_ARM64}" "${SHA_DARWIN_AMD64}" "${SHA_LINUX_AMD64}" "${SHA_LINUX_ARM64}"; do
  grep -qF "sha256 \"${sha}\"" "${FORMULA}" || {
    echo "FAIL: missing sha256 ${sha}" >&2
    exit 1
  }
done

grep -qF 'license "BUSL-1.1"' "${FORMULA}" || { echo "FAIL: missing license BUSL-1.1" >&2; exit 1; }
grep -qF 'bin.install "swazz-engine"' "${FORMULA}" || { echo "FAIL: missing bin.install" >&2; exit 1; }
grep -qF 'bin.install_symlink "swazz-engine" => "swazz"' "${FORMULA}" || { echo "FAIL: missing bin.install_symlink" >&2; exit 1; }
if grep -Eq '^[[:space:]]*version[[:space:]]+' "${FORMULA}"; then
  echo "FAIL: Formula/swazz.rb must not contain an explicit version line" >&2
  exit 1
fi
grep -qF 'assert_match version.to_s' "${FORMULA}" || { echo "FAIL: missing assert_match version.to_s" >&2; exit 1; }

# 2. Reject prerelease and invalid tags with exit 2 and no files created
for bad_tag in "v1.3.0-rc.1" "1.3.0" "v1.3" $'v1.3.0\nextra'; do
  BAD_OUT="${TMP_ROOT}/bad_tag_$(printf '%s' "${bad_tag}" | tr -cd 'a-zA-Z0-9')"
  mkdir -p "${BAD_OUT}"
  assert_exit_2_no_files "invalid tag '${bad_tag}'" "${BAD_OUT}" \
    bash "${UPDATER}" --out-dir "${BAD_OUT}" --sums-file "${SUMS_VALID}" "${bad_tag}"
done

# 3. Reject mismatched --expected-sums-sha256 and missing archive
MISMATCH_OUT="${TMP_ROOT}/mismatch"
mkdir -p "${MISMATCH_OUT}"
assert_exit_2_no_files "mismatched expected-sums-sha256" "${MISMATCH_OUT}" \
  bash "${UPDATER}" \
    --out-dir "${MISMATCH_OUT}" \
    --sums-file "${SUMS_VALID}" \
    --expected-sums-sha256 "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" \
    "v1.3.0"

SUMS_MISSING="${TMP_ROOT}/SHA256SUMS.missing.txt"
grep -v "linux-arm64" "${SUMS_VALID}" > "${SUMS_MISSING}"
MISSING_OUT="${TMP_ROOT}/missing_arch"
mkdir -p "${MISSING_OUT}"
assert_exit_2_no_files "missing archive in SHA256SUMS.txt" "${MISSING_OUT}" \
  bash "${UPDATER}" --out-dir "${MISSING_OUT}" --sums-file "${SUMS_MISSING}" "v1.3.0"

# 4. Verify .github/workflows/release.yml invariants
for pattern in \
  'concurrency:' \
  'cancel-in-progress: false' \
  'overwrite_files: false' \
  '--sort=name' \
  '--mtime=' \
  '--owner=0' \
  '--group=0' \
  '--numeric-owner' \
  'gzip -n' \
  'gh release view' \
  'git diff --no-renames --name-only' \
  'FINAL_HEAD_OID' \
  'headRefOid' \
  '-X main.Version=' \
  'linux-arm64' \
  'SHA256SUMS.txt' \
  'darwin-arm64.tar.gz' \
  'darwin-amd64.tar.gz' \
  'linux-amd64.tar.gz' \
  'linux-arm64.tar.gz' \
  "startsWith(github.ref, 'refs/tags/v') && !contains(github.ref_name, '-')" \
  'createCommitOnBranch' \
  'isValid'; do
  grep -qF -- "${pattern}" "${RELEASE_YML}" || {
    echo "FAIL: release.yml missing expected pattern: ${pattern}" >&2
    exit 1
  }
done

if grep -Eq '(^|[[:space:]])git[[:space:]]+commit([[:space:]]|$)' "${RELEASE_YML}"; then
  echo "FAIL: release.yml must not run local 'git commit'" >&2
  exit 1
fi
if grep -qF 'git push --force-with-lease' "${RELEASE_YML}"; then
  echo "FAIL: release.yml must not run 'git push --force-with-lease'" >&2
  exit 1
fi

# 5. Behavioral tests executing extracted release.yml workflow steps with mock gh & git
STEP_CHECK_RELEASE="${TMP_ROOT}/step_check_release.sh"
STEP_VERIFY_RELEASE="${TMP_ROOT}/step_verify_release.sh"
STEP_GEN_FORMULA="${TMP_ROOT}/step_gen_formula.sh"
STEP_OPEN_PR="${TMP_ROOT}/step_open_pr.sh"

ruby -ryaml -e '
  wf = YAML.load_file(ARGV[0])
  rb_steps = wf.fetch("jobs").fetch("release-binaries").fetch("steps")
  uh_steps = wf.fetch("jobs").fetch("update-homebrew-formula").fetch("steps")
  File.write(ARGV[1], rb_steps.find { |s| s["name"] == "Check existing release completeness" }.fetch("run"))
  File.write(ARGV[2], rb_steps.find { |s| s["name"] == "Verify published release assets and export SHA256SUMS hash" }.fetch("run"))
  File.write(ARGV[3], uh_steps.find { |s| s["name"] == "Generate Formula/swazz.rb from verified SHA256SUMS.txt" }.fetch("run"))
  File.write(ARGV[4], uh_steps.find { |s| s["name"] == "Create signed commit and open Homebrew PR" }.fetch("run"))
' "${RELEASE_YML}" "${STEP_CHECK_RELEASE}" "${STEP_VERIFY_RELEASE}" "${STEP_GEN_FORMULA}" "${STEP_OPEN_PR}"

MOCK_BIN="${TMP_ROOT}/mock_bin"
mkdir -p "${MOCK_BIN}"

if ! command -v sha256sum >/dev/null 2>&1; then
  cat > "${MOCK_BIN}/sha256sum" <<'EOF'
#!/usr/bin/env bash
exec shasum -a 256 "$@"
EOF
  chmod +x "${MOCK_BIN}/sha256sum"
fi

cat > "${MOCK_BIN}/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cmd="${1:-}"
sub="${2:-}"
shift 2 || true

case "${cmd}:${sub}" in
  release:view)
    if [ "${MOCK_GH_RELEASE_404:-false}" = "true" ]; then
      echo "release not found" >&2
      exit 1
    fi
    cat "${MOCK_GH_RELEASE_JSON}"
    ;;
  release:download)
    dir=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --dir) dir="$2"; shift 2 ;;
        --repo|--pattern) shift 2 ;;
        *) shift ;;
      esac
    done
    cp -f "${MOCK_GH_ASSETS_DIR}/"* "${dir}/"
    ;;
  api:graphql)
    cat >/dev/null
    printf '{"data":{"createCommitOnBranch":{"commit":{"oid":"%s","signature":{"isValid":true}}}}}\n' "${MOCK_GQL_COMMIT_OID}"
    ;;
  api:*)
    endpoint="${sub}"
    method="GET"
    for arg in "$@"; do
      if [ "${arg}" = "POST" ]; then method="POST"; fi
    done
    if [[ "${endpoint}" == *"/git/ref/heads/"* ]]; then
      if [ "${MOCK_REF_CALL_COUNT_FILE:-}" != "" ]; then
        c=0
        [ -f "${MOCK_REF_CALL_COUNT_FILE}" ] && c="$(cat "${MOCK_REF_CALL_COUNT_FILE}")"
        c=$((c + 1))
        printf '%s' "${c}" > "${MOCK_REF_CALL_COUNT_FILE}"
        if [ "${c}" -ge 2 ] && [ -n "${MOCK_REF_SECOND_OID:-}" ]; then
          if [[ " $* " == *" --jq "* ]]; then
            printf '%s\n' "${MOCK_REF_SECOND_OID}"
          else
            printf '{"object":{"sha":"%s"}}\n' "${MOCK_REF_SECOND_OID}"
          fi
          exit 0
        fi
      fi
      if [ "${MOCK_REF_EXISTS:-false}" = "true" ]; then
        if [[ " $* " == *" --jq "* ]]; then
          printf '%s\n' "${MOCK_REF_OID}"
        else
          printf '{"object":{"sha":"%s"}}\n' "${MOCK_REF_OID}"
        fi
      else
        echo "gh: Not Found (HTTP 404)" >&2
        exit 1
      fi
    elif [[ "${endpoint}" == *"/commits/"* ]]; then
      if [[ " $* " == *" --jq "* ]]; then
        printf '%s\n' "${MOCK_COMMIT_VERIFIED:-true}"
      else
        printf '{"commit":{"verification":{"verified":%s}}}\n' "${MOCK_COMMIT_VERIFIED:-true}"
      fi
    elif [[ "${endpoint}" == *"/contents/Formula/swazz.rb"* ]]; then
      printf '%s\n' "${MOCK_REMOTE_BLOB_SHA:-}"
    elif [ "${method}" = "POST" ] && [[ "${endpoint}" == *"/git/refs" ]]; then
      printf '{"ref":"refs/heads/chore/homebrew-1.3.0"}\n'
    fi
    ;;
  pr:list)
    printf '%s\n' "${MOCK_PR_LIST_JSON:-[]}"
    ;;
  pr:create)
    printf 'https://github.com/SecH0us3/swazz/pull/9999\n'
    ;;
  pr:view)
    printf '%s\n' "${MOCK_PR_VIEW_OID}"
    ;;
  *)
    echo "Unexpected mock gh call: ${cmd} ${sub} $*" >&2
    exit 1
    ;;
esac
EOF
chmod +x "${MOCK_BIN}/gh"

# 5a. Partial & divergent release tests on extracted Check existing release completeness
REL_TEST_DIR="${TMP_ROOT}/rel_test"
mkdir -p "${REL_TEST_DIR}/assets"
REL_TAG="v1.3.0"
ALL_ASSETS=(
  "swazz-${REL_TAG}-darwin-arm64.tar.gz"
  "swazz-${REL_TAG}-darwin-amd64.tar.gz"
  "swazz-${REL_TAG}-linux-amd64.tar.gz"
  "swazz-${REL_TAG}-linux-arm64.tar.gz"
  "swazz-engine-linux-amd64"
  "swazz-engine-linux-arm64"
  "swazz-engine-darwin-amd64"
  "swazz-engine-darwin-arm64"
  "swazz-engine-windows-amd64.exe"
)
for f in "${ALL_ASSETS[@]}"; do
  printf 'content-%s\n' "${f}" > "${REL_TEST_DIR}/assets/${f}"
done
(cd "${REL_TEST_DIR}/assets" && PATH="${MOCK_BIN}:${PATH}" sha256sum "${ALL_ASSETS[@]}" > SHA256SUMS.txt)
VALID_SUMS_SHA256="$(compute_sha256 "${REL_TEST_DIR}/assets/SHA256SUMS.txt")"
BUILD_EXPECTED_SHA256="1111111111111111111111111111111111111111111111111111111111111111"

# New release (404) -> pins RELEASE_EXPECTED_SUMS_SHA256 to build EXPECTED_SUMS_SHA256
ENV_NEW="${REL_TEST_DIR}/env_new"
: > "${ENV_NEW}"
(
  cd "${TMP_ROOT}"
  PATH="${MOCK_BIN}:${PATH}" \
  RELEASE_TAG="v1.3.0" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  GITHUB_ENV="${ENV_NEW}" \
  EXPECTED_SUMS_SHA256="${BUILD_EXPECTED_SHA256}" \
  MOCK_GH_RELEASE_404="true" \
  bash "${STEP_CHECK_RELEASE}"
)
grep -qFx "RELEASE_EXPECTED_SUMS_SHA256=${BUILD_EXPECTED_SHA256}" "${ENV_NEW}" || {
  echo "FAIL: new release preflight should pin RELEASE_EXPECTED_SUMS_SHA256 to EXPECTED_SUMS_SHA256" >&2
  exit 1
}

# Existing release with 0 assets -> pins RELEASE_EXPECTED_SUMS_SHA256 to build EXPECTED_SUMS_SHA256
printf '{"assets":[]}\n' > "${REL_TEST_DIR}/empty.json"
ENV_EMPTY="${REL_TEST_DIR}/env_empty"
: > "${ENV_EMPTY}"
(
  cd "${TMP_ROOT}"
  PATH="${MOCK_BIN}:${PATH}" \
  RELEASE_TAG="v1.3.0" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  GITHUB_ENV="${ENV_EMPTY}" \
  EXPECTED_SUMS_SHA256="${BUILD_EXPECTED_SHA256}" \
  MOCK_GH_RELEASE_JSON="${REL_TEST_DIR}/empty.json" \
  bash "${STEP_CHECK_RELEASE}"
)
grep -qFx "RELEASE_EXPECTED_SUMS_SHA256=${BUILD_EXPECTED_SHA256}" "${ENV_EMPTY}" || {
  echo "FAIL: empty existing release preflight should pin RELEASE_EXPECTED_SUMS_SHA256 to EXPECTED_SUMS_SHA256" >&2
  exit 1
}

# Partial 1: archive exists without SHA256SUMS.txt -> exit 1
printf '{"assets":[{"name":"swazz-v1.3.0-darwin-arm64.tar.gz"}]}\n' > "${REL_TEST_DIR}/partial1.json"
set +e
(
  cd "${TMP_ROOT}"
  PATH="${MOCK_BIN}:${PATH}" \
  RELEASE_TAG="v1.3.0" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  GITHUB_ENV="${REL_TEST_DIR}/env_p1" \
  EXPECTED_SUMS_SHA256="${BUILD_EXPECTED_SHA256}" \
  MOCK_GH_RELEASE_JSON="${REL_TEST_DIR}/partial1.json" \
  bash "${STEP_CHECK_RELEASE}"
) >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL: partial release (archive without SHA256SUMS.txt) should fail" >&2; exit 1; }

# Partial 2: SHA256SUMS.txt exists without an archive -> exit 1
printf '{"assets":[{"name":"SHA256SUMS.txt"},{"name":"swazz-v1.3.0-darwin-arm64.tar.gz"}]}\n' > "${REL_TEST_DIR}/partial2.json"
set +e
(
  cd "${TMP_ROOT}"
  PATH="${MOCK_BIN}:${PATH}" \
  RELEASE_TAG="v1.3.0" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  GITHUB_ENV="${REL_TEST_DIR}/env_p2" \
  EXPECTED_SUMS_SHA256="${BUILD_EXPECTED_SHA256}" \
  MOCK_GH_RELEASE_JSON="${REL_TEST_DIR}/partial2.json" \
  bash "${STEP_CHECK_RELEASE}"
) >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL: partial release (SHA256SUMS.txt without all archives) should fail" >&2; exit 1; }

# Complete existing release -> validates 9-entry manifest & pins RELEASE_EXPECTED_SUMS_SHA256 to existing SHA256SUMS.txt
ruby -rjson -e '
  names = ARGV + ["SHA256SUMS.txt"]
  puts JSON.generate({ "assets" => names.map { |n| { "name" => n } } })
' "${ALL_ASSETS[@]}" > "${REL_TEST_DIR}/complete.json"
ENV_COMPLETE="${REL_TEST_DIR}/env_complete"
: > "${ENV_COMPLETE}"
(
  cd "${TMP_ROOT}"
  PATH="${MOCK_BIN}:${PATH}" \
  RELEASE_TAG="v1.3.0" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  GITHUB_ENV="${ENV_COMPLETE}" \
  EXPECTED_SUMS_SHA256="${BUILD_EXPECTED_SHA256}" \
  MOCK_GH_RELEASE_JSON="${REL_TEST_DIR}/complete.json" \
  MOCK_GH_ASSETS_DIR="${REL_TEST_DIR}/assets" \
  bash "${STEP_CHECK_RELEASE}"
)
grep -qFx "RELEASE_EXPECTED_SUMS_SHA256=${VALID_SUMS_SHA256}" "${ENV_COMPLETE}" || {
  echo "FAIL: complete existing release preflight should pin RELEASE_EXPECTED_SUMS_SHA256 to existing SHA256SUMS.txt digest" >&2
  exit 1
}

# Divergent assets: all 10 assets present, but one archive mismatches SHA256SUMS.txt -> exit 1
cp -r "${REL_TEST_DIR}/assets" "${REL_TEST_DIR}/divergent_assets"
printf 'corrupted\n' > "${REL_TEST_DIR}/divergent_assets/swazz-v1.3.0-linux-arm64.tar.gz"

set +e
(
  cd "${TMP_ROOT}"
  PATH="${MOCK_BIN}:${PATH}" \
  RELEASE_TAG="v1.3.0" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  GITHUB_ENV="${REL_TEST_DIR}/env_div" \
  EXPECTED_SUMS_SHA256="${BUILD_EXPECTED_SHA256}" \
  MOCK_GH_RELEASE_JSON="${REL_TEST_DIR}/complete.json" \
  MOCK_GH_ASSETS_DIR="${REL_TEST_DIR}/divergent_assets" \
  bash "${STEP_CHECK_RELEASE}"
) >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL: divergent assets before publish should fail" >&2; exit 1; }

# Divergent assets before formula generation -> exit 1
DIVERGENT_SUMS_HASH="$(compute_sha256 "${REL_TEST_DIR}/divergent_assets/SHA256SUMS.txt")"
set +e
(
  cd "${TMP_ROOT}"
  PATH="${MOCK_BIN}:${PATH}" \
  VERSION_TAG="v1.3.0" \
  EXPECTED_SUMS_SHA256="${DIVERGENT_SUMS_HASH}" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  MOCK_GH_ASSETS_DIR="${REL_TEST_DIR}/divergent_assets" \
  bash "${STEP_GEN_FORMULA}"
) >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL: divergent assets before formula generation should fail" >&2; exit 1; }

# 5a-verify. Behavioral matrix on extracted verify_release step
run_verify_release_case() {
  local assets_dir="$1"
  local expected_digest="$2"
  local out_file="$3"
  : > "${out_file}"
  (
    cd "${TMP_ROOT}"
    PATH="${MOCK_BIN}:${PATH}" \
    RELEASE_TAG="v1.3.0" \
    GH_TOKEN="dummy" \
    GITHUB_REPOSITORY="SecH0us3/swazz" \
    GITHUB_OUTPUT="${out_file}" \
    RELEASE_EXPECTED_SUMS_SHA256="${expected_digest}" \
    MOCK_GH_ASSETS_DIR="${assets_dir}" \
    bash "${STEP_VERIFY_RELEASE}"
  )
}

# Matrix 1: manifest with only 1 archive -> exit 1
cp -r "${REL_TEST_DIR}/assets" "${REL_TEST_DIR}/vr_one_archive"
head -n 1 "${REL_TEST_DIR}/assets/SHA256SUMS.txt" > "${REL_TEST_DIR}/vr_one_archive/SHA256SUMS.txt"
SUMS_HASH_1="$(compute_sha256 "${REL_TEST_DIR}/vr_one_archive/SHA256SUMS.txt")"
set +e
run_verify_release_case "${REL_TEST_DIR}/vr_one_archive" "${SUMS_HASH_1}" "${REL_TEST_DIR}/vr_out_1" >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL (verify_release matrix 1): 1-archive manifest should fail" >&2; exit 1; }

# Matrix 2: manifest with 4 archives without 5 raw binaries -> exit 1
cp -r "${REL_TEST_DIR}/assets" "${REL_TEST_DIR}/vr_four_archives"
head -n 4 "${REL_TEST_DIR}/assets/SHA256SUMS.txt" > "${REL_TEST_DIR}/vr_four_archives/SHA256SUMS.txt"
SUMS_HASH_2="$(compute_sha256 "${REL_TEST_DIR}/vr_four_archives/SHA256SUMS.txt")"
set +e
run_verify_release_case "${REL_TEST_DIR}/vr_four_archives" "${SUMS_HASH_2}" "${REL_TEST_DIR}/vr_out_2" >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL (verify_release matrix 2): 4-archive manifest without raw binaries should fail" >&2; exit 1; }

# Matrix 3: manifest with duplicate line -> exit 1
cp -r "${REL_TEST_DIR}/assets" "${REL_TEST_DIR}/vr_dup"
head -n 1 "${REL_TEST_DIR}/assets/SHA256SUMS.txt" >> "${REL_TEST_DIR}/vr_dup/SHA256SUMS.txt"
SUMS_HASH_3="$(compute_sha256 "${REL_TEST_DIR}/vr_dup/SHA256SUMS.txt")"
set +e
run_verify_release_case "${REL_TEST_DIR}/vr_dup" "${SUMS_HASH_3}" "${REL_TEST_DIR}/vr_out_3" >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL (verify_release matrix 3): duplicate line in manifest should fail" >&2; exit 1; }

# Matrix 4: manifest with extraneous file/path -> exit 1
cp -r "${REL_TEST_DIR}/assets" "${REL_TEST_DIR}/vr_extra"
printf 'extra\n' > "${REL_TEST_DIR}/vr_extra/extra.txt"
(cd "${REL_TEST_DIR}/vr_extra" && PATH="${MOCK_BIN}:${PATH}" sha256sum ./extra.txt >> SHA256SUMS.txt)
SUMS_HASH_4="$(compute_sha256 "${REL_TEST_DIR}/vr_extra/SHA256SUMS.txt")"
set +e
run_verify_release_case "${REL_TEST_DIR}/vr_extra" "${SUMS_HASH_4}" "${REL_TEST_DIR}/vr_out_4" >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL (verify_release matrix 4): extraneous path in manifest should fail" >&2; exit 1; }

# Matrix 5: manifest with wrong hash -> exit 1
cp -r "${REL_TEST_DIR}/assets" "${REL_TEST_DIR}/vr_bad_hash"
sed '1s/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' \
  "${REL_TEST_DIR}/assets/SHA256SUMS.txt" > "${REL_TEST_DIR}/vr_bad_hash/SHA256SUMS.txt"
SUMS_HASH_5="$(compute_sha256 "${REL_TEST_DIR}/vr_bad_hash/SHA256SUMS.txt")"
set +e
run_verify_release_case "${REL_TEST_DIR}/vr_bad_hash" "${SUMS_HASH_5}" "${REL_TEST_DIR}/vr_out_5" >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL (verify_release matrix 5): wrong hash in manifest should fail" >&2; exit 1; }

# Matrix 6: substitution attack (manifest + archives consistently replaced, digest != RELEASE_EXPECTED_SUMS_SHA256) -> exit 1
cp -r "${REL_TEST_DIR}/assets" "${REL_TEST_DIR}/vr_substituted"
printf 'tampered-content\n' > "${REL_TEST_DIR}/vr_substituted/swazz-v1.3.0-darwin-arm64.tar.gz"
(cd "${REL_TEST_DIR}/vr_substituted" && PATH="${MOCK_BIN}:${PATH}" sha256sum "${ALL_ASSETS[@]}" > SHA256SUMS.txt)
set +e
run_verify_release_case "${REL_TEST_DIR}/vr_substituted" "${VALID_SUMS_SHA256}" "${REL_TEST_DIR}/vr_out_6" >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL (verify_release matrix 6): substituted manifest+archives with mismatched digest should fail" >&2; exit 1; }

# Matrix 7: valid manifest with all 9 files and matching RELEASE_EXPECTED_SUMS_SHA256 -> exit 0
VR_OUT_VALID="${REL_TEST_DIR}/vr_out_valid"
run_verify_release_case "${REL_TEST_DIR}/assets" "${VALID_SUMS_SHA256}" "${VR_OUT_VALID}"
grep -qFx "sha256sums_sha256=${VALID_SUMS_SHA256}" "${VR_OUT_VALID}" || {
  echo "FAIL (verify_release matrix 7): expected sha256sums_sha256=${VALID_SUMS_SHA256} in GITHUB_OUTPUT" >&2
  exit 1
}

# 5b-5e. Behavioral tests on extracted Create signed commit and open Homebrew PR
REMOTE_REPO="${TMP_ROOT}/remote.git"
WORK_REPO="${TMP_ROOT}/work_repo"
git init -q --bare "${REMOTE_REPO}"
git clone -q "${REMOTE_REPO}" "${WORK_REPO}"
git -C "${WORK_REPO}" config user.name "Test"
git -C "${WORK_REPO}" config user.email "test@example.com"
mkdir -p "${WORK_REPO}/Formula"
echo "keep" > "${WORK_REPO}/other.txt"
echo "old" > "${WORK_REPO}/Formula/swazz.rb"
git -C "${WORK_REPO}" add other.txt Formula/swazz.rb
git -C "${WORK_REPO}" commit -q --no-gpg-sign -m "base"
git -C "${WORK_REPO}" branch -M master
git -C "${WORK_REPO}" push -q origin master
BASE_OID="$(git -C "${WORK_REPO}" rev-parse HEAD)"

# Create rename-attack branch on remote
git -C "${WORK_REPO}" checkout -q -b chore/homebrew-1.3.0
git -C "${WORK_REPO}" mv -f other.txt Formula/swazz.rb
git -C "${WORK_REPO}" commit -q --no-gpg-sign -m "rename attack"
RENAME_OID="$(git -C "${WORK_REPO}" rev-parse HEAD)"
git -C "${WORK_REPO}" push -q origin chore/homebrew-1.3.0

# Create valid-update branch on remote under a temp ref then point chore/homebrew-1.3.0 when needed
git -C "${WORK_REPO}" checkout -q master

# 5b: Rename attack on existing branch -> exit 1
echo "updated" > "${WORK_REPO}/Formula/swazz.rb"
set +e
(
  cd "${WORK_REPO}"
  PATH="${MOCK_BIN}:${PATH}" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  VERSION_TAG="v1.3.0" \
  MOCK_REF_EXISTS="true" \
  MOCK_REF_OID="${RENAME_OID}" \
  MOCK_COMMIT_VERIFIED="true" \
  bash "${STEP_OPEN_PR}"
) >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL: rename attack branch should be rejected" >&2; exit 1; }

# 5c: HEAD OID mismatch before gh pr create -> exit 1
COUNT_FILE="${TMP_ROOT}/ref_calls"
rm -f "${COUNT_FILE}"
set +e
(
  cd "${WORK_REPO}"
  PATH="${MOCK_BIN}:${PATH}" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  VERSION_TAG="v1.3.0" \
  MOCK_REF_EXISTS="false" \
  MOCK_GQL_COMMIT_OID="${BASE_OID}" \
  MOCK_REF_CALL_COUNT_FILE="${COUNT_FILE}" \
  MOCK_REF_SECOND_OID="deadbeefdeadbeefdeadbeefdeadbeefdeadbeef" \
  bash "${STEP_OPEN_PR}"
) >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL: HEAD OID mismatch before gh pr create should fail" >&2; exit 1; }

# 5d: headRefOid mismatch after gh pr create -> exit 1
rm -f "${COUNT_FILE}"
set +e
(
  cd "${WORK_REPO}"
  PATH="${MOCK_BIN}:${PATH}" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  VERSION_TAG="v1.3.0" \
  MOCK_REF_EXISTS="false" \
  MOCK_GQL_COMMIT_OID="${BASE_OID}" \
  MOCK_REF_CALL_COUNT_FILE="${COUNT_FILE}" \
  MOCK_REF_SECOND_OID="${BASE_OID}" \
  MOCK_PR_VIEW_OID="deadbeefdeadbeefdeadbeefdeadbeefdeadbeef" \
  bash "${STEP_OPEN_PR}"
) >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -ne 0 ] || { echo "FAIL: headRefOid mismatch after gh pr create should fail" >&2; exit 1; }

# 5e: Valid scenario with matching FINAL_HEAD_OID before & after gh pr create -> exit 0
rm -f "${COUNT_FILE}"
(
  cd "${WORK_REPO}"
  PATH="${MOCK_BIN}:${PATH}" \
  GH_TOKEN="dummy" \
  GITHUB_REPOSITORY="SecH0us3/swazz" \
  VERSION_TAG="v1.3.0" \
  MOCK_REF_EXISTS="false" \
  MOCK_GQL_COMMIT_OID="${BASE_OID}" \
  MOCK_REF_CALL_COUNT_FILE="${COUNT_FILE}" \
  MOCK_REF_SECOND_OID="${BASE_OID}" \
  MOCK_PR_VIEW_OID="${BASE_OID}" \
  bash "${STEP_OPEN_PR}"
)

# 6. If Formula/swazz.rb exists in repo root, syntax-check it
if [ -f "${ROOT_DIR}/Formula/swazz.rb" ]; then
  ruby -c "${ROOT_DIR}/Formula/swazz.rb" >/dev/null
fi

echo "PASS: all Homebrew formula tests passed."

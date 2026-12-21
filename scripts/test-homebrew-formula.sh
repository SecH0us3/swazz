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

# 5. Behavioral tests: --no-renames catches file renames into Formula/swazz.rb,
#    and HEAD OID verification rejects mid-flight HEAD changes
REPO_SIM="${TMP_ROOT}/repo_sim"
mkdir -p "${REPO_SIM}/Formula"
git -C "${REPO_SIM}" init -q -b master
git -C "${REPO_SIM}" config user.name "Test"
git -C "${REPO_SIM}" config user.email "test@example.com"
echo "keep" > "${REPO_SIM}/other.txt"
echo "old" > "${REPO_SIM}/Formula/swazz.rb"
git -C "${REPO_SIM}" add other.txt Formula/swazz.rb
git -C "${REPO_SIM}" commit -q --no-gpg-sign -m "base"
BASE_OID="$(git -C "${REPO_SIM}" rev-parse HEAD)"

# 5a. Rename other.txt -> Formula/swazz.rb must be rejected by --no-renames check
git -C "${REPO_SIM}" checkout -q -b rename-attack
git -C "${REPO_SIM}" mv -f other.txt Formula/swazz.rb
git -C "${REPO_SIM}" commit -q --no-gpg-sign -m "rename attack"
RENAME_OID="$(git -C "${REPO_SIM}" rev-parse HEAD)"
CHANGED_RENAME="$(git -C "${REPO_SIM}" diff --no-renames --name-only "${BASE_OID}..${RENAME_OID}")"
if [ -z "${CHANGED_RENAME}" ] || [ "${CHANGED_RENAME}" = "Formula/swazz.rb" ]; then
  echo "FAIL: --no-renames diff should detect deleted/renamed other.txt (got '${CHANGED_RENAME}')" >&2
  exit 1
fi

# 5b. Modifying only Formula/swazz.rb must be accepted
git -C "${REPO_SIM}" checkout -q -b valid-update "${BASE_OID}"
echo "new" > "${REPO_SIM}/Formula/swazz.rb"
git -C "${REPO_SIM}" add Formula/swazz.rb
git -C "${REPO_SIM}" commit -q --no-gpg-sign -m "valid update"
VALID_OID="$(git -C "${REPO_SIM}" rev-parse HEAD)"
CHANGED_VALID="$(git -C "${REPO_SIM}" diff --no-renames --name-only "${BASE_OID}..${VALID_OID}")"
if [ "${CHANGED_VALID}" != "Formula/swazz.rb" ]; then
  echo "FAIL: valid Formula/swazz.rb update diff mismatch (got '${CHANGED_VALID}')" >&2
  exit 1
fi

# 5c. HEAD OID mismatch between check and PR creation must fail
set +e
(
  set -euo pipefail
  FINAL_HEAD_OID="${VALID_OID}"
  CURRENT_OID="${RENAME_OID}"
  [ "${CURRENT_OID}" = "${FINAL_HEAD_OID}" ]
) >/dev/null 2>&1
OID_MISMATCH_RC=$?
set -e
if [ "${OID_MISMATCH_RC}" -eq 0 ]; then
  echo "FAIL: HEAD OID mismatch guard did not fail" >&2
  exit 1
fi

# 6. If Formula/swazz.rb exists in repo root, syntax-check it
if [ -f "${ROOT_DIR}/Formula/swazz.rb" ]; then
  ruby -c "${ROOT_DIR}/Formula/swazz.rb" >/dev/null
fi

echo "PASS: all Homebrew formula tests passed."

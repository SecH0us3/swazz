#!/usr/bin/env bash
# Copyright (c) 2026 Swazz Authors
# This file is part of Swazz
# Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
# See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: update-homebrew-formula.sh [--out-dir <DIR>] [--sums-file <PATH>] [--expected-sums-sha256 <HEX>] <RELEASE_TAG>
EOF
  exit 2
}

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

OUT_DIR="."
SUMS_FILE=""
EXPECTED_SUMS_SHA256=""
RELEASE_TAG=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --out-dir)
      [ "$#" -ge 2 ] || usage
      OUT_DIR="$2"
      shift 2
      ;;
    --sums-file)
      [ "$#" -ge 2 ] || usage
      SUMS_FILE="$2"
      shift 2
      ;;
    --expected-sums-sha256)
      [ "$#" -ge 2 ] || usage
      EXPECTED_SUMS_SHA256="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    -*)
      echo "Error: unknown option: $1" >&2
      usage
      ;;
    *)
      if [ -n "${RELEASE_TAG}" ]; then
        echo "Error: unexpected extra argument: $1" >&2
        usage
      fi
      RELEASE_TAG="$1"
      shift
      ;;
  esac
done

if [ -z "${RELEASE_TAG}" ]; then
  echo "Error: RELEASE_TAG is required." >&2
  exit 2
fi

case "${RELEASE_TAG}" in
  *$'\n'*|*$'\r'*)
    echo "Error: RELEASE_TAG must not contain newline or carriage return characters." >&2
    exit 2
    ;;
esac

if ! [[ "${RELEASE_TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Error: RELEASE_TAG must match ^v[0-9]+\\.[0-9]+\\.[0-9]+\$ (got '${RELEASE_TAG}')." >&2
  exit 2
fi

if [ -z "${SUMS_FILE}" ] || [ ! -f "${SUMS_FILE}" ]; then
  echo "Error: --sums-file must point to an existing SHA256SUMS.txt file." >&2
  exit 2
fi

if [ -n "${EXPECTED_SUMS_SHA256}" ]; then
  if ! [[ "${EXPECTED_SUMS_SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Error: --expected-sums-sha256 must be a 64-character lowercase hex string." >&2
    exit 2
  fi
  ACTUAL_SUMS_SHA256="$(compute_sha256 "${SUMS_FILE}")"
  if [ "${ACTUAL_SUMS_SHA256}" != "${EXPECTED_SUMS_SHA256}" ]; then
    echo "Error: SHA256SUMS.txt checksum mismatch (expected ${EXPECTED_SUMS_SHA256}, got ${ACTUAL_SUMS_SHA256})." >&2
    exit 2
  fi
fi

extract_sha256() {
  local archive="$1"
  local match_count
  local hash

  match_count="$(awk -v target="${archive}" '$2 == target { count++ } END { print count + 0 }' "${SUMS_FILE}")"
  if [ "${match_count}" -ne 1 ]; then
    echo "Error: expected exactly 1 entry for '${archive}' in ${SUMS_FILE}, found ${match_count}." >&2
    exit 2
  fi

  hash="$(awk -v target="${archive}" '$2 == target { print $1 }' "${SUMS_FILE}")"
  if ! [[ "${hash}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Error: invalid SHA-256 hash '${hash}' for '${archive}'." >&2
    exit 2
  fi

  printf '%s' "${hash}"
}

ARCHIVE_DARWIN_ARM64="swazz-${RELEASE_TAG}-darwin-arm64.tar.gz"
ARCHIVE_DARWIN_AMD64="swazz-${RELEASE_TAG}-darwin-amd64.tar.gz"
ARCHIVE_LINUX_AMD64="swazz-${RELEASE_TAG}-linux-amd64.tar.gz"
ARCHIVE_LINUX_ARM64="swazz-${RELEASE_TAG}-linux-arm64.tar.gz"

SHA_DARWIN_ARM64="$(extract_sha256 "${ARCHIVE_DARWIN_ARM64}")"
SHA_DARWIN_AMD64="$(extract_sha256 "${ARCHIVE_DARWIN_AMD64}")"
SHA_LINUX_AMD64="$(extract_sha256 "${ARCHIVE_LINUX_AMD64}")"
SHA_LINUX_ARM64="$(extract_sha256 "${ARCHIVE_LINUX_ARM64}")"

BASE_URL="https://github.com/SecH0us3/swazz/releases/download/${RELEASE_TAG}"
FORMULA_DIR="${OUT_DIR}/Formula"
FORMULA_PATH="${FORMULA_DIR}/swazz.rb"

mkdir -p "${FORMULA_DIR}"
TMP_FORMULA="$(mktemp "${FORMULA_DIR}/.swazz.rb.XXXXXX")"
trap 'rm -f "${TMP_FORMULA}"' EXIT

cat > "${TMP_FORMULA}" <<EOF
class Swazz < Formula
  desc "Smart API Fuzzer for Swagger/OpenAPI specifications"
  homepage "https://github.com/SecH0us3/swazz"
  license "BUSL-1.1"

  on_macos do
    if Hardware::CPU.arm?
      url "${BASE_URL}/${ARCHIVE_DARWIN_ARM64}"
      sha256 "${SHA_DARWIN_ARM64}"
    else
      url "${BASE_URL}/${ARCHIVE_DARWIN_AMD64}"
      sha256 "${SHA_DARWIN_AMD64}"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "${BASE_URL}/${ARCHIVE_LINUX_ARM64}"
      sha256 "${SHA_LINUX_ARM64}"
    else
      url "${BASE_URL}/${ARCHIVE_LINUX_AMD64}"
      sha256 "${SHA_LINUX_AMD64}"
    end
  end

  def install
    bin.install "swazz-engine"
    bin.install_symlink "swazz-engine" => "swazz"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/swazz-engine version")
    assert_match version.to_s, shell_output("#{bin}/swazz version")
  end
end
EOF

chmod 0644 "${TMP_FORMULA}"
mv "${TMP_FORMULA}" "${FORMULA_PATH}"
trap - EXIT

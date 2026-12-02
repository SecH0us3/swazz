#!/usr/bin/env bash
# Copyright (c) 2026 Swazz Authors
# This file is part of Swazz
# Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
# See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

# 1. Detect base branch and merge base
BASE_REF="${1:-}"
if [ -z "$BASE_REF" ]; then
  if [ -n "$GITHUB_BASE_REF" ]; then
    BASE_REF="origin/$GITHUB_BASE_REF"
  elif git show-ref --verify --quiet refs/remotes/origin/master; then
    BASE_REF="origin/master"
  elif git show-ref --verify --quiet refs/remotes/origin/main; then
    BASE_REF="origin/main"
  elif git show-ref --verify --quiet refs/heads/master; then
    BASE_REF="master"
  elif git show-ref --verify --quiet refs/heads/main; then
    BASE_REF="main"
  else
    BASE_REF="HEAD~1"
  fi
fi

MERGE_BASE=$(git merge-base "$BASE_REF" HEAD 2>/dev/null || echo "")
if [ -z "$MERGE_BASE" ]; then
  # If no merge base found (shallow clone or initial commit), run smoke test
  echo "tests/e2e/swazz.spec.ts"
  exit 0
fi

CHANGED_FILES=$(git diff "$MERGE_BASE"..HEAD --name-only 2>/dev/null || echo "")

if [ -z "$CHANGED_FILES" ]; then
  echo "NONE"
  exit 0
fi

SPECS=()
RUN_ALL=false
HAS_UI_CHANGES=false

# 2. Iterate changed files and map to Playwright E2E spec files
while IFS= read -r file; do
  [ -z "$file" ] && continue

  case "$file" in
    # Global / Infrastructure changes that alter E2E runtime → trigger full suite
    playwright.config.ts|package.json|package-lock.json|tests/e2e/run-e2e.sh|packages/edge/wrangler.toml)
      RUN_ALL=true
      break
      ;;

    # Browser extension: capture -> HAR download -> dashboard upload round trip
    packages/extension/*)
      SPECS+=("tests/e2e/extension-har.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # Changes directly to E2E spec files
    tests/e2e/*.spec.ts)
      SPECS+=("$file")
      HAS_UI_CHANGES=true
      ;;

    # Auth, Passkeys, Session & User management
    packages/edge/src/routes/auth*|packages/web/src/components/*Auth*|packages/web/src/components/*Login*|packages/web/src/hooks/useAuth*)
      SPECS+=("tests/e2e/session.spec.ts" "tests/e2e/two-factor-auth.spec.ts" "tests/e2e/guest-login.spec.ts" "tests/e2e/login-ux.spec.ts" "tests/e2e/login-history.spec.ts")
      HAS_UI_CHANGES=true
      ;;
    packages/edge/src/routes/passkey*|packages/web/src/components/*Passkey*)
      SPECS+=("tests/e2e/passkeys.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # MCP (Model Context Protocol)
    packages/web/src/components/*MCP*)
      SPECS+=("tests/e2e/mcp.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # License, trials & feature gating
    packages/web/src/components/UserSettings/LicenseTab*|packages/web/src/components/UserSettings/ContactSales*|packages/web/src/utils/license*|packages/web/src/services/licenseService*|packages/edge/src/services/license*|packages/edge/src/middleware/license*)
      SPECS+=("tests/e2e/trial-license.spec.ts" "tests/e2e/feature-gating.spec.ts" "tests/e2e/settings.spec.ts" "tests/e2e/config-sidebar-toggles.spec.ts" "tests/e2e/advanced-settings.spec.ts" "tests/e2e/payload-settings.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # Settings, Sidebar & Toggles
    packages/web/src/components/UserSettings*|packages/web/src/components/ConfigSidebar*|packages/web/src/components/*Settings*)
      SPECS+=("tests/e2e/settings.spec.ts" "tests/e2e/config-sidebar-toggles.spec.ts" "tests/e2e/advanced-settings.spec.ts" "tests/e2e/payload-settings.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # Projects, RBAC, Audit Trail & Team
    packages/edge/src/routes/projects*|packages/web/src/components/*Project*|packages/web/src/components/*Audit*|packages/edge/src/routes/rbac*)
      SPECS+=("tests/e2e/projects.spec.ts" "tests/e2e/project-settings.spec.ts" "tests/e2e/rbac.spec.ts" "tests/e2e/audit-trail.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # Runners UI
    packages/edge/src/routes/runners*|packages/web/src/components/*Runner*)
      SPECS+=("tests/e2e/runners.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # Scheduler & Automations
    packages/edge/src/routes/scheduler*|packages/web/src/components/*Scheduler*)
      SPECS+=("tests/e2e/scheduler.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # Webhooks & Notifications
    packages/edge/src/routes/webhooks*|packages/web/src/components/*Webhook*)
      SPECS+=("tests/e2e/webhooks.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # Analytics, Triage & Admin Logs
    packages/edge/src/routes/analytics*|packages/web/src/components/*Log*|packages/web/src/components/*Triage*)
      SPECS+=("tests/e2e/analytics.spec.ts" "tests/e2e/admin-logs.spec.ts" "tests/e2e/log-filtering.spec.ts" "tests/e2e/triage-and-history.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # HAR & Spec Ingestion UI
    packages/web/src/components/*HAR*)
      SPECS+=("tests/e2e/har-import.spec.ts" "tests/e2e/api-specs-and-guest-restrictions.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # BOLA, OWASP & Diff
    packages/web/src/components/*Compare*|packages/web/src/components/*Diff*|packages/web/src/components/*BOLA*)
      SPECS+=("tests/e2e/bola.spec.ts" "tests/e2e/owasp-and-diff.spec.ts" "tests/e2e/compare.spec.ts")
      HAS_UI_CHANGES=true
      ;;

    # Generic frontend/edge files
    packages/web/*|packages/edge/*)
      HAS_UI_CHANGES=true
      RUN_ALL=true
      break
      ;;

    # Open-redirect detection: engine phase/package and the vulnerable demo API it is tested on
    packages/container/internal/openredirect/*|packages/container/internal/runner/open_redirect_phase*|demo/src/*)
      SPECS+=("tests/e2e/open-redirect.spec.ts")
      ;;

    # Pure backend container engine, demo, scripts, docs, CI workflows
    packages/container/*|demo/*|scripts/*|*.md|docs/*|.github/*)
      ;;

    # Any other unmapped file
    *)
      ;;
  esac
done <<< "$CHANGED_FILES"

# 3. Output result
if [ "$RUN_ALL" = true ]; then
  echo "ALL"
  exit 0
fi

if [ "$HAS_UI_CHANGES" = false ] && [ ${#SPECS[@]} -eq 0 ]; then
  echo "NONE"
  exit 0
fi

# Filter and output existing unique spec paths
EXISTING_SPECS=()
for s in "${SPECS[@]}"; do
  if [ -f "$s" ]; then
    EXISTING_SPECS+=("$s")
  fi
done

if [ ${#EXISTING_SPECS[@]} -eq 0 ]; then
  echo "NONE"
  exit 0
fi

echo "${EXISTING_SPECS[@]}" | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ *$//'

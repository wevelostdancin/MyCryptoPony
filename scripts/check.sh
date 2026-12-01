#!/usr/bin/env bash
# Единственный цикл проверок локально и в CI: check|fast|fix
set -euo pipefail
export PIP_CACHE_DIR="${PIP_CACHE_DIR:-.pip-audit-cache}"
export UV_CACHE_DIR="${UV_CACHE_DIR:-$PWD/.uv-cache}"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mode="${1:-check}"
step=""
files=()
while IFS= read -r f; do files+=("$f"); done < <(git ls-files -co --exclude-standard 2>/dev/null || true)
run_step() {
  step="$1"
  shift
  echo "== $step"
  "$@" || { echo "FAILED: $step" >&2; exit 1; }
}
case "$mode" in
  fix)
    run_step "ruff check --fix" uv run ruff check --fix .
    run_step "ruff format" uv run ruff format .
    ;;
  fast)
    run_step "ruff check" uv run ruff check .
    run_step "ruff format --check" uv run ruff format --check .
    run_step "mypy" uv run mypy mycryptopony.py tests
    run_step "pytest" uv run pytest -q
    run_step "detect-secrets" uv run detect-secrets-hook --baseline .secrets.baseline ${files[@]+"${files[@]}"}
    run_step "git diff --cached --check" git diff --cached --check
    ;;
  check)
    run_step "uv lock --check" uv lock --check
    run_step "ruff check" uv run ruff check .
    run_step "ruff format --check" uv run ruff format --check .
    run_step "mypy" uv run mypy mycryptopony.py tests
    run_step "pytest --cov" uv run pytest -q --cov=mycryptopony --cov-report=term-missing
    run_step "bandit" uv run bandit -q mycryptopony.py
    if [ "${SKIP_NETWORK:-0}" = "1" ]; then
      echo "== pip-audit (SKIPPED: SKIP_NETWORK=1)"
    else
      run_step "pip-audit" uv run pip-audit --skip-editable --cache-dir .pip-audit-cache
    fi
    run_step "detect-secrets" uv run detect-secrets-hook --baseline .secrets.baseline ${files[@]+"${files[@]}"}
    run_step "git diff HEAD --check" git diff HEAD --check
    ;;
  *)
    echo "usage: scripts/check.sh <check|fast|fix>" >&2
    exit 2
    ;;
esac
echo "ALL CHECKS PASSED ($mode)"

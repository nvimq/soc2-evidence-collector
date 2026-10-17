#!/usr/bin/env bash
# Check that the tools a make target needs are installed.
#
#   scripts/check-prereqs.sh [lint|test|demo|scan|all]     (default: all)
#
# lint: what `make lint` runs.   test: what `make test` runs.
# demo: what `make demo` runs (cluster and container tools are only needed here).
# scan: what the gitleaks targets run.   all: every profile.
set -euo pipefail

profile="${1:-all}"
case "${profile}" in
  lint|test|demo|scan|all) ;;
  *)
    echo "usage: $0 [lint|test|demo|scan|all]" >&2
    exit 2
    ;;
esac

missing=0

# wanted <profile>...: true when the selected profile is one of the arguments (or all).
wanted() {
  [[ "${profile}" == "all" ]] && return 0
  local p
  for p in "$@"; do
    [[ "${p}" == "${profile}" ]] && return 0
  done
  return 1
}

# check_tool "<profiles>" <tool> "<install hint>" "<version command>"
check_tool() {
  local profiles="$1" tool="$2" install_cmd="$3" ver_cmd="$4"
  # shellcheck disable=SC2086
  wanted ${profiles} || return 0
  if ! command -v "${tool}" >/dev/null 2>&1; then
    printf "  %-15s [MISSING] -> install: %s\n" "${tool}" "${install_cmd}"
    missing=$((missing + 1))
    return 0
  fi
  local version
  version=$(eval "${ver_cmd}" 2>&1 | head -n 1) || true
  printf "  %-15s [OK] (%s)\n" "${tool}" "${version}"
}

# python3 >= 3.11 (profiles: test demo)
check_python() {
  wanted test demo || return 0
  if ! command -v python3 >/dev/null 2>&1; then
    printf "  %-15s [MISSING] -> install: brew install python@3.11\n" "python3"
    missing=$((missing + 1))
    return 0
  fi
  local ver
  ver=$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')
  if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
    printf "  %-15s [OK] (Python %s, >= 3.11 required)\n" "python3" "${ver}"
  else
    printf "  %-15s [MISSING] -> found Python %s, >= 3.11 required: brew install python@3.11\n" "python3" "${ver}"
    missing=$((missing + 1))
  fi
}

# uv or pip, used to create the virtualenv (profiles: test demo)
check_package_manager() {
  wanted test demo || return 0
  if command -v uv >/dev/null 2>&1; then
    printf "  %-15s [OK] (%s)\n" "uv" "$(uv --version 2>&1 | head -n 1)"
  elif command -v pip3 >/dev/null 2>&1 || command -v pip >/dev/null 2>&1; then
    local pip_cmd="pip3"
    command -v pip3 >/dev/null 2>&1 || pip_cmd="pip"
    printf "  %-15s [OK] (%s)\n" "pip" "$("${pip_cmd}" --version 2>&1 | head -n 1)"
  else
    printf "  %-15s [MISSING] -> install: brew install uv\n" "uv/pip"
    missing=$((missing + 1))
  fi
}

echo "Checking prerequisites for soc2-evidence-collector (profile: ${profile})..."

check_python
check_package_manager
check_tool "lint" "ruff" "brew install ruff" "ruff --version"
check_tool "lint" "yamllint" "brew install yamllint" "yamllint --version | awk '{print \$NF}'"
check_tool "lint" "shellcheck" "brew install shellcheck" "shellcheck --version | awk '/version:/ {print \$2}'"
check_tool "lint" "actionlint" "brew install actionlint" "actionlint -version"
check_tool "scan" "gitleaks" "brew install gitleaks" "gitleaks version"

if [ "${missing}" -ne 0 ]; then
  echo ""
  echo "Error: ${missing} required prerequisite(s) missing for profile '${profile}'." >&2
  exit 1
fi

echo "All prerequisites satisfied for profile '${profile}'."

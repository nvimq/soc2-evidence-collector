#!/usr/bin/env bash
set -euo pipefail

missing=0

echo "Checking required tools and prerequisites:"

check_python() {
  if command -v python3 >/dev/null 2>&1; then
    local py_ver py_major py_minor
    py_ver=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')
    py_major=$(python3 -c 'import sys; print(sys.version_info.major)')
    py_minor=$(python3 -c 'import sys; print(sys.version_info.minor)')
    if [ "$py_major" -eq 3 ] && [ "$py_minor" -ge 11 ]; then
      printf "  [OK] %-12s Python %s (>= 3.11 required)\n" "python3" "$py_ver"
    else
      printf "  [MISSING] %-12s found Python %s but >= 3.11 required (install: brew install python@3.11)\n" "python3" "$py_ver"
      missing=$((missing + 1))
    fi
  else
    printf "  [MISSING] %-12s not found (install: brew install python@3.11)\n" "python3"
    missing=$((missing + 1))
  fi
}

check_package_manager() {
  if command -v uv >/dev/null 2>&1; then
    local uv_ver
    uv_ver=$(uv --version 2>&1 | head -n 1)
    printf "  [OK] %-12s %s\n" "uv" "$uv_ver"
  elif command -v pip >/dev/null 2>&1 || command -v pip3 >/dev/null 2>&1; then
    local pip_cmd="pip3"
    command -v pip >/dev/null 2>&1 && pip_cmd="pip"
    local pip_ver
    pip_ver=$("$pip_cmd" --version 2>&1 | head -n 1)
    printf "  [OK] %-12s %s\n" "pip" "$pip_ver"
  else
    printf "  [MISSING] %-12s neither uv nor pip found (install: brew install uv)\n" "uv/pip"
    missing=$((missing + 1))
  fi
}

check_tool() {
  local name="$1"
  local cmd="$2"
  local ver_flag="$3"
  local brew_pkg="$4"

  if command -v "$cmd" >/dev/null 2>&1; then
    local ver
    ver=$("$cmd" "$ver_flag" 2>&1 | head -n 1)
    printf "  [OK] %-12s %s\n" "$name" "$ver"
  else
    printf "  [MISSING] %-12s not found (install: brew install %s)\n" "$name" "$brew_pkg"
    missing=$((missing + 1))
  fi
}

check_python
check_package_manager
check_tool "ruff" "ruff" "--version" "ruff"
check_tool "yamllint" "yamllint" "--version" "yamllint"
check_tool "shellcheck" "shellcheck" "--version" "shellcheck"
check_tool "actionlint" "actionlint" "-version" "actionlint"
check_tool "gitleaks" "gitleaks" "version" "gitleaks"

if [ "$missing" -gt 0 ]; then
  echo ""
  echo "Error: $missing prerequisite tool(s) missing. Please install them before proceeding." >&2
  exit 1
fi

echo ""
echo "All prerequisites satisfied."
exit 0

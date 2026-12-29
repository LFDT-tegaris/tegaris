#!/usr/bin/env bash
openpc_require_heavy_lock() {
  local actual expected owner ancestor
  expected="$(git rev-parse --path-format=absolute --git-common-dir)/openpc-heavy.lock" || return
  actual="$(readlink /proc/$$/fd/9 2>/dev/null || true)"
  # A bare return in an EXIT trap inherits the triggering command's status,
  # even after successful flock. Return the actual verification result.
  if [ "$actual" = "$expected" ]; then flock -n 9; return $?; fi
  # Node/pnpm may close non-stdio descriptors. The still-live ancestor wrapper
  # must retain the canonical descriptor and its lock for the entire child run.
  owner="${OPENPC_HEAVY_LOCK_OWNER_PID:-}"
  [[ "$owner" =~ ^[1-9][0-9]*$ ]] || return 96
  ancestor="$$"
  while [ "$ancestor" -gt 1 ] && [ "$ancestor" != "$owner" ]; do
    ancestor="$(awk '/^PPid:/ {print $2}' "/proc/$ancestor/status")" || return 96
    [[ "$ancestor" =~ ^[0-9]+$ ]] || return 96
  done
  [ "$ancestor" = "$owner" ] || return 96
  [ "$(readlink "/proc/$owner/fd/9")" = "$expected" ] || return 96
  if flock -n "$expected" true; then
    echo 'The ancestor heavy-job lock is not held.' >&2
    return 96
  fi
}

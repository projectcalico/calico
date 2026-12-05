# shellcheck shell=bash
# Sourced with key paths as arguments; returns non-zero if any key fails to load.

# A running agent may already hold the key that cloned the repo; a new one would hide it.
if [ -z "${SSH_AUTH_SOCK:-}" ]; then
  eval "$(ssh-agent -s)" >/dev/null || return 1
fi

# ssh-add refuses a key that others can read, and a secret file may be read-only.
for key in "$@"; do
  copy="$(mktemp)" || return 1
  install -m 0600 "${key}" "${copy}" && ssh-add -q "${copy}"
  loaded=$?
  rm -f "${copy}"
  [ "${loaded}" -eq 0 ] || return 1
done

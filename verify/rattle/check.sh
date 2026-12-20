#!/bin/bash
# check.sh RATTLE_DIR [TARGET...]: proves Budlum's Rattle crates with the
# Rattle checkout in RATTLE_DIR (its `rattle/` folder, after ./bootstrap.sh).
# With no target it builds //quorum, whose build succeeds only if every
# contract is proved. //legacy_quorum is the pre-fix code and must fail.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
rattle=$(realpath "${1:?usage: check.sh RATTLE_DIR [TARGET...]}")
shift
[ -x "$rattle/build/rattle" ] || { echo "error: $rattle/build/rattle is missing; run its ./bootstrap.sh" >&2; exit 2; }
ln -sfn "$rattle" "$here/.rattle"
cd "$here"
exec bazelisk build "${@:-//quorum}"

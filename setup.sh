#!/usr/bin/env bash
# Create a virtualenv and install MockValidator into it.
#
#   ./setup.sh            core only (sign + send + report)
#   ./setup.sh --chain    also install bittensor (registration + metagraph)
#   ./setup.sh --dev      also install the stub miner and test dependencies
#   ./setup.sh --all      everything
set -euo pipefail

cd "$(dirname "$0")"

VENV="${VENV:-.venv}"
EXTRAS=""
for arg in "$@"; do
  case "$arg" in
    --chain) EXTRAS="${EXTRAS},chain" ;;
    --dev)   EXTRAS="${EXTRAS},dev" ;;
    --all)   EXTRAS="${EXTRAS},chain,dev" ;;
    *) echo "unknown option: $arg" >&2; exit 1 ;;
  esac
done

PY="${PYTHON:-python3}"
if ! "$PY" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)'; then
  echo "MockValidator needs Python 3.10 or newer; $PY is $($PY --version 2>&1)" >&2
  echo "Set PYTHON=/path/to/python3.12 and re-run." >&2
  exit 1
fi

if [ ! -d "$VENV" ]; then
  echo "creating $VENV"
  "$PY" -m venv "$VENV"
fi

"$VENV/bin/pip" install --quiet --upgrade pip

if [ -n "$EXTRAS" ]; then
  echo "installing mockvalidator[${EXTRAS#,}]"
  "$VENV/bin/pip" install --quiet -e ".[${EXTRAS#,}]"
else
  echo "installing mockvalidator"
  "$VENV/bin/pip" install --quiet -e .
fi

echo
echo "done. Next:"
echo "  $VENV/bin/mockvalidator --help"
echo
echo "Smoke test against a local stub miner (needs --dev or --all):"
echo "  $VENV/bin/python tools/stub_miner.py --uri //Dave --port 8091 &"
echo "  $VENV/bin/mockvalidator --uri //Alice --miners miners/local.json --problems problems"

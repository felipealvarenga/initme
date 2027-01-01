#!/usr/bin/env sh
set -eu

BASE_URL="__INITME_BASE_URL__"
CFG_DIR="${INITME_CONFIG_DIR:-$HOME/.config/initme}"
HOOK_FILE="$CFG_DIR/hook.py"

if ! command -v python3 >/dev/null 2>&1; then
  echo "InitMe auto-sync requires python3." >&2
  exit 1
fi

if [ "${1:-}" = "--uninstall" ]; then
  shift
  if [ -f "$HOOK_FILE" ]; then
    python3 "$HOOK_FILE" --uninstall "$@"
    if [ "$#" -eq 0 ]; then
      rm -f "$HOOK_FILE"
    fi
  fi
  echo "InitMe auto-sync uninstalled (token left at $CFG_DIR/token)."
  exit 0
fi

mkdir -p "$CFG_DIR"
chmod 700 "$CFG_DIR"

TOKEN="${INITME_TOKEN:-}"
if [ -z "$TOKEN" ] && [ ! -f "$CFG_DIR/token" ]; then
  if [ -r /dev/tty ]; then
    printf "Paste your InitMe personal token (inm_...): " >/dev/tty
    stty -echo </dev/tty 2>/dev/null || true
    IFS= read -r TOKEN </dev/tty || true
    stty echo </dev/tty 2>/dev/null || true
    printf "\n" >/dev/tty
  fi
fi

if [ -n "$TOKEN" ]; then
  umask 077
  printf "%s\n" "$TOKEN" > "$CFG_DIR/token"
  chmod 600 "$CFG_DIR/token"
elif [ ! -f "$CFG_DIR/token" ]; then
  echo "Missing INITME_TOKEN. Run \`initme token create laptop\` on your InitMe server, then:" >&2
  echo "  curl -fsSL $BASE_URL/sync/install.sh | INITME_TOKEN=\"<TOKEN>\" sh" >&2
  exit 1
fi

printf "%s/mcp\n" "$BASE_URL" > "$CFG_DIR/url"
curl -fsSL "$BASE_URL/sync/hook.py" -o "$HOOK_FILE"
chmod 755 "$HOOK_FILE"
python3 "$HOOK_FILE" --install "$@"

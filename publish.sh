#!/usr/bin/env bash
# Publish a daily Ghost brief to the RSS feed and push to GitHub Pages.
# Usage: publish.sh <markdown-file> [title]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PRIVATE_DIR="${GHOST_BRIEFS_PRIVATE:-/workspace/ghost-briefs-private}"
PRIVATE_BRIEFS="$PRIVATE_DIR/briefs"
PASSPHRASE_FILE="${GHOST_BRIEFS_PASSPHRASE:-$PRIVATE_DIR/passphrase}"

usage() {
  echo "Usage: $0 <markdown-file> [title]" >&2
  echo "  Converts the markdown brief to field-encrypted HTML, upserts" >&2
  echo "  today's RSS item (Europe/Istanbul date), saves the markdown to" >&2
  echo "  ${PRIVATE_BRIEFS}/YYYY-MM-DD.md, writes the styled (encrypted)" >&2
  echo "  brief page and briefs/index.enc, keeps the newest 60 items," >&2
  echo "  then commits and pushes. The RSS feed is encrypted too." >&2
  exit 2
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
fi
if [[ $# -lt 1 || $# -gt 2 ]]; then
  usage
fi

MD_SRC="$1"
if [[ ! -f "$MD_SRC" ]]; then
  echo "error: markdown file not found: $MD_SRC" >&2
  exit 1
fi
# Resolve to an absolute path before any further cwd assumptions.
MD_SRC="$(cd "$(dirname "$MD_SRC")" && pwd)/$(basename "$MD_SRC")"

# --- Privacy guard: refuse to publish if the brief matches any private blocklist pattern.
# The blocklist lives outside this public repo (override with GHOST_BRIEFS_BLOCKLIST).
BLOCKLIST="${GHOST_BRIEFS_BLOCKLIST:-$PRIVATE_DIR/blocklist.txt}"
if [[ ! -f "$BLOCKLIST" ]]; then
  echo "error: privacy blocklist missing ($BLOCKLIST); refusing to publish" >&2
  exit 3
fi
while IFS= read -r pat; do
  [[ -z "$pat" || "$pat" == \#* ]] && continue
  if grep -qiP -- "$pat" "$MD_SRC"; then
    echo "error: brief matches a privacy pattern; refusing to publish. Remove personal info and retry:" >&2
    grep -niP -- "$pat" "$MD_SRC" >&2 || true
    exit 3
  fi
done < "$BLOCKLIST"

if [[ ! -f "$PASSPHRASE_FILE" ]]; then
  echo "error: passphrase file missing ($PASSPHRASE_FILE); refusing to publish" >&2
  exit 1
fi

command -v python3 >/dev/null || { echo "error: python3 is required" >&2; exit 1; }
command -v git >/dev/null || { echo "error: git is required" >&2; exit 1; }

DATE="$(TZ=Europe/Istanbul date +%Y-%m-%d)"
DEFAULT_TITLE="Ghost Brief — ${DATE}"
TITLE="${2:-$DEFAULT_TITLE}"

mkdir -p "$PRIVATE_BRIEFS"
MD_DEST="$PRIVATE_BRIEFS/${DATE}.md"

# Copy into a temp file first so publishing the already-saved
# private briefs/YYYY-MM-DD.md (same path as the destination) is safe.
TMP_MD="$(mktemp)"
trap 'rm -f "$TMP_MD"' EXIT
cp "$MD_SRC" "$TMP_MD"
cp "$TMP_MD" "$MD_DEST"
chmod 600 "$MD_DEST" 2>/dev/null || true

export GHOST_BRIEF_TITLE="$TITLE"
export GHOST_BRIEF_DATE="$DATE"
export GHOST_BRIEF_MD="$MD_DEST"
export GHOST_BRIEF_FEED="$SCRIPT_DIR/feed.xml"
export GHOST_BRIEFS_PRIVATE="$PRIVATE_DIR"
export GHOST_BRIEFS_PASSPHRASE="$PASSPHRASE_FILE"

python3 "$SCRIPT_DIR/generate.py"

# Drop leftover plaintext sources and the old embedded key from the public tree.
git rm -f --ignore-unmatch -- briefs/*.md briefs/index.json assets/k.js >/dev/null 2>&1 || true

# Scan every public file (not just today's markdown) before it can be committed.
scan_fail=0
while IFS= read -r -d '' f; do
  while IFS= read -r pat; do
    [[ -z "$pat" || "$pat" == \#* ]] && continue
    if grep -qiP -- "$pat" "$f"; then
      echo "error: public file matches a privacy pattern; refusing to publish:" >&2
      echo "  $f" >&2
      grep -niP -- "$pat" "$f" >&2 || true
      scan_fail=1
    fi
  done < "$BLOCKLIST"
done < <(find "$SCRIPT_DIR" -type f ! -path "$SCRIPT_DIR/.git/*" ! -path "$SCRIPT_DIR/__pycache__/*" ! -name "*.pyc" -print0)
if [[ "$scan_fail" -ne 0 ]]; then
  exit 3
fi

# Refuse if the passphrase itself leaked into the public tree.
# Use the file as a fixed-string pattern so the value is never printed.
if grep -Frl --exclude-dir=.git --exclude-dir=__pycache__ -f "$PASSPHRASE_FILE" "$SCRIPT_DIR" >/tmp/gb-pass-leak.files 2>/dev/null; then
  # grep -f may match empty lines; keep only real file hits excluding the passphrase path itself
  if [[ -s /tmp/gb-pass-leak.files ]]; then
    echo "error: a public file appears to contain the passphrase; refusing to publish." >&2
    while IFS= read -r leaked; do
      echo "  $leaked" >&2
    done < /tmp/gb-pass-leak.files
    rm -f /tmp/gb-pass-leak.files
    exit 3
  fi
fi
rm -f /tmp/gb-pass-leak.files

# Commit only if the feed or brief actually changed.
git add -- "feed.xml" "index.html" "robots.txt" ".nojekyll" ".gitignore" "README.md" "publish.sh" "generate.py" "assets" "briefs"
if git diff --cached --quiet; then
  echo "No changes to publish for ${DATE}."
  # Still try to push in case a previous commit was left unpushed.
else
  git commit -m "Brief ${DATE}: ${TITLE}"
fi

# Make sure we are on main and have the right upstream.
current_branch="$(git rev-parse --abbrev-ref HEAD)"
if [[ "$current_branch" != "main" ]]; then
  echo "warning: on branch ${current_branch}, expected main" >&2
fi

if git rev-parse --abbrev-ref --symbolic-full-name '@{u}' >/dev/null 2>&1; then
  git push
else
  git push -u origin HEAD
fi

echo "Published ${DATE}."
echo "Feed: ${FEED_URL:-https://alfapigeon.github.io/ghost-briefs/feed.xml}"

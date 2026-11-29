#!/usr/bin/env bash
# Publish a daily Ghost brief to the RSS feed and push to GitHub Pages.
# Usage: publish.sh <markdown-file> [title]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

usage() {
  echo "Usage: $0 <markdown-file> [title]" >&2
  echo "  Converts the markdown brief to HTML, upserts today's RSS item" >&2
  echo "  (Europe/Istanbul date), writes briefs/YYYY-MM-DD.md, the" >&2
  echo "  styled brief page, and briefs/index.json, keeps the newest" >&2
  echo "  60 items, then commits and pushes." >&2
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
BLOCKLIST="${GHOST_BRIEFS_BLOCKLIST:-/workspace/ghost-briefs-private/blocklist.txt}"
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

command -v python3 >/dev/null || { echo "error: python3 is required" >&2; exit 1; }
command -v git >/dev/null || { echo "error: git is required" >&2; exit 1; }

DATE="$(TZ=Europe/Istanbul date +%Y-%m-%d)"
DEFAULT_TITLE="Ghost Brief — ${DATE}"
TITLE="${2:-$DEFAULT_TITLE}"

mkdir -p "$SCRIPT_DIR/briefs"
MD_DEST="$SCRIPT_DIR/briefs/${DATE}.md"

# Copy into a temp file first so publishing the already-saved
# briefs/YYYY-MM-DD.md (same path as the destination) is safe.
TMP_MD="$(mktemp)"
trap 'rm -f "$TMP_MD"' EXIT
cp "$MD_SRC" "$TMP_MD"
cp "$TMP_MD" "$MD_DEST"

export GHOST_BRIEF_TITLE="$TITLE"
export GHOST_BRIEF_DATE="$DATE"
export GHOST_BRIEF_MD="$MD_DEST"
export GHOST_BRIEF_FEED="$SCRIPT_DIR/feed.xml"

python3 "$SCRIPT_DIR/generate.py"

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

# Commit only if the feed or brief actually changed.
git add -- "feed.xml" "index.html" ".nojekyll" ".gitignore" "README.md" "publish.sh" "generate.py" "assets" "briefs"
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

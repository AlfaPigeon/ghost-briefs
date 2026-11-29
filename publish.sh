#!/usr/bin/env bash
# Publish a daily Ghost brief to the RSS feed and push to GitHub Pages.
# Usage: publish.sh <markdown-file> [title]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

usage() {
  echo "Usage: $0 <markdown-file> [title]" >&2
  echo "  Converts the markdown brief to HTML, upserts today's RSS item" >&2
  echo "  (Europe/Istanbul date), keeps the newest 60 items, saves" >&2
  echo "  briefs/YYYY-MM-DD.md, then commits and pushes." >&2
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

python3 - << 'PY'
import html
import os
import re
import sys
from datetime import datetime
from email.utils import format_datetime, parsedate_to_datetime
from pathlib import Path
from xml.etree import ElementTree as ET
from zoneinfo import ZoneInfo

SITE = "https://alfapigeon.github.io/ghost-briefs"
FEED_URL = f"{SITE}/feed.xml"
ATOM_NS = "http://www.w3.org/2005/Atom"
MAX_ITEMS = 60
ISTANBUL = ZoneInfo("Europe/Istanbul")

title = os.environ["GHOST_BRIEF_TITLE"]
date_str = os.environ["GHOST_BRIEF_DATE"]
md_path = Path(os.environ["GHOST_BRIEF_MD"])
feed_path = Path(os.environ["GHOST_BRIEF_FEED"])
md_text = md_path.read_text(encoding="utf-8").strip() + "\n"
guid = f"{SITE}/briefs/{date_str}"
item_link = f"{SITE}/briefs/{date_str}.md"


def standalone_headings_to_atx(text: str) -> str:
    """Turn a lone **Heading** line into ## Heading for the markdown lib."""
    lines = []
    for line in text.splitlines():
        m = re.fullmatch(r"\s*\*\*(.+?)\*\*\s*", line)
        if m:
            lines.append(f"## {m.group(1)}")
        else:
            lines.append(line)
    return "\n".join(lines)


def inline_format(s: str) -> str:
    token_re = re.compile(
        r"\[([^\]]+)\]\((https?://[^\s)]+)\)"
        r"|(https?://[^\s<>)\]]+?)(?=[.,;:!?)]*(?:\s|$))"
        r"|\*\*(.+?)\*\*"
    )
    parts = []
    pos = 0
    for m in token_re.finditer(s):
        parts.append(html.escape(s[pos:m.start()]))
        if m.group(1) is not None:
            parts.append(
                f'<a href="{html.escape(m.group(2), quote=True)}">{html.escape(m.group(1))}</a>'
            )
        elif m.group(3) is not None:
            url = m.group(3)
            parts.append(
                f'<a href="{html.escape(url, quote=True)}">{html.escape(url)}</a>'
            )
        else:
            parts.append(f"<strong>{html.escape(m.group(4))}</strong>")
        pos = m.end()
    parts.append(html.escape(s[pos:]))
    return "".join(parts)


def simple_md_to_html(text: str) -> str:
    out = []
    in_list = False

    def close_list():
        nonlocal in_list
        if in_list:
            out.append("</ul>")
            in_list = False

    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = raw.strip()
        if not stripped:
            close_list()
            continue
        hm = re.fullmatch(r"\*\*(.+)\*\*", stripped)
        if hm:
            close_list()
            out.append(f"<h2>{html.escape(hm.group(1))}</h2>")
            continue
        if stripped.startswith(("- ", "* ")):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{inline_format(stripped[2:].strip())}</li>")
            continue
        close_list()
        out.append(f"<p>{inline_format(stripped)}</p>")
    close_list()
    return "\n".join(out)


def md_to_html(text: str) -> str:
    try:
        import markdown  # type: ignore

        body = markdown.markdown(
            standalone_headings_to_atx(text),
            extensions=["nl2br", "sane_lists"],
        )
        if body.strip():
            return body.strip()
    except Exception:
        pass
    return simple_md_to_html(text)


def cdata(s: str) -> str:
    return s.replace("]]>", "]]]]><![CDATA[>")


def xml_escape(s: str) -> str:
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def local_name(tag: str) -> str:
    return tag.split("}", 1)[-1]


def text_of(elem, child_name: str, default: str = "") -> str:
    for child in list(elem):
        if local_name(child.tag) == child_name:
            return (child.text or "").strip()
    return default


def parse_existing_items(feed_file: Path):
    if not feed_file.is_file():
        return []
    try:
        tree = ET.parse(feed_file)
    except ET.ParseError as exc:
        print(f"error: cannot parse {feed_file}: {exc}", file=sys.stderr)
        sys.exit(1)
    root = tree.getroot()
    channel = root.find("channel")
    if channel is None:
        # Handle a default namespace if present.
        channel = root.find("{http://backend.userland.com/rss2}channel")
    if channel is None:
        for el in root.iter():
            if local_name(el.tag) == "channel":
                channel = el
                break
    if channel is None:
        return []
    items = []
    for item in list(channel):
        if local_name(item.tag) != "item":
            continue
        items.append(
            {
                "title": text_of(item, "title"),
                "link": text_of(item, "link"),
                "guid": text_of(item, "guid"),
                "pubDate": text_of(item, "pubDate"),
                "description": text_of(item, "description"),
            }
        )
    return items


def pubdate_key(pub: str):
    try:
        return parsedate_to_datetime(pub)
    except Exception:
        return datetime.min.replace(tzinfo=ISTANBUL)


now = datetime.now(ISTANBUL)
html_body = md_to_html(md_text)
items = parse_existing_items(feed_path)

existing = None
kept = []
for item in items:
    if item["guid"] == guid or item["guid"].rstrip("/") == guid or item["link"] == item_link:
        existing = item
    else:
        kept.append(item)

pub_date = existing["pubDate"] if existing and existing.get("pubDate") else format_datetime(now)
# email.utils.format_datetime uses GMT-style for UTC; for Istanbul it emits +0300.

new_item = {
    "title": title,
    "link": item_link,
    "guid": guid,
    "pubDate": pub_date,
    "description": html_body,
}

# Newest first: the upserted item stays at the top, others keep prior order
# (already newest-first) but are re-sorted by pubDate as a safety net.
kept.sort(key=lambda it: pubdate_key(it["pubDate"]), reverse=True)
final_items = [new_item] + kept
final_items = final_items[:MAX_ITEMS]

last_build = format_datetime(now)
lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
    "  <channel>",
    "    <title>Ghost Daily Brief</title>",
    f"    <link>{SITE}/</link>",
    "    <description>Daily morning briefs on AI agents, AI/ML, VR, and cybersecurity.</description>",
    "    <language>en</language>",
    f"    <lastBuildDate>{xml_escape(last_build)}</lastBuildDate>",
    f'    <atom:link href="{FEED_URL}" rel="self" type="application/rss+xml"/>',
]
for it in final_items:
    lines.extend(
        [
            "    <item>",
            f"      <title>{xml_escape(it['title'])}</title>",
            f"      <link>{xml_escape(it['link'])}</link>",
            f'      <guid isPermaLink="false">{xml_escape(it["guid"])}</guid>',
            f"      <pubDate>{xml_escape(it['pubDate'])}</pubDate>",
            f"      <description><![CDATA[{cdata(it['description'])}]]></description>",
            "    </item>",
        ]
    )
lines.extend(["  </channel>", "</rss>", ""])
feed_path.write_text("\n".join(lines), encoding="utf-8")

action = "replaced" if existing else "added"
print(f"{action} item for {date_str}: {title}")
print(f"items in feed: {len(final_items)}")
PY

# Commit only if the feed or brief actually changed.
git add -- "feed.xml" "index.html" ".nojekyll" "README.md" "briefs/${DATE}.md" "briefs/.gitkeep" "publish.sh"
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

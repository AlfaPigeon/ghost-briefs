#!/usr/bin/env python3
"""Build feed.xml, briefs/index.json, and per-brief HTML pages."""

from __future__ import annotations

import html
import json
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
MAX_ITEMS = 60
ISTANBUL = ZoneInfo("Europe/Istanbul")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CVSS_RE = re.compile(
    r"cvss(?:\s*v?\d+(?:\.\d+)?)?(?:\s*(?:score|base(?:\s*score)?))?\s*[:=]?\s*(\d+(?:\.\d+)?)",
    re.IGNORECASE,
)

SECTION_RULES = (
    ("security", re.compile(r"cyber|secur|cve|vulnerab|exploit|threat|malware", re.I)),
    ("vr", re.compile(r"\bvr\b|virtual reality|\bxr\b|headset|mixed reality", re.I)),
    ("agents", re.compile(r"agent", re.I)),
    ("aiml", re.compile(r"ai\s*/\s*ml|ai-ml|machine learning|\bllm\b|\bai\b|\bml\b", re.I)),
)

SECTION_LABEL = {
    "agents": "Agents",
    "aiml": "AI/ML",
    "vr": "VR",
    "security": "Security",
    "other": "Other",
}

ROOT = Path(__file__).resolve().parent
BRIEFS_DIR = ROOT / "briefs"


def section_id(name: str) -> str:
    for sid, pattern in SECTION_RULES:
        if pattern.search(name):
            return sid
    return "other"


def parse_item_line(raw: str) -> dict:
    line = raw.strip()
    md_links = list(re.finditer(r"\[([^\]]+)\]\((https?://[^\s)]+)\)", line))
    bare = list(
        re.finditer(r"https?://[^\s<>)\]]+?(?=[.,;:!?)]*(?:\s|$))", line)
    )
    candidates = []
    for m in md_links:
        candidates.append((m.start(), m.end(), m.group(2), "md"))
    for m in bare:
        candidates.append((m.start(), m.end(), m.group(0), "bare"))
    url = candidates[-1][2] if candidates else None
    text = line
    if candidates and candidates[-1][3] == "bare":
        start, end, _, _ = candidates[-1]
        text = (line[:start] + line[end:]).strip()
    text = re.sub(r"\[([^\]]+)\]\((https?://[^\s)]+)\)", r"\1", text)
    text = re.sub(r"\s+", " ", text).strip()
    item = {"text": text}
    if url:
        item["url"] = url
    return item


def parse_markdown(text: str) -> list[dict]:
    sections: list[dict] = []
    current: dict | None = None

    def ensure_section(name: str) -> dict:
        nonlocal current
        current = {"name": name, "id": section_id(name), "items": []}
        sections.append(current)
        return current

    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = raw.strip()
        if not stripped:
            continue
        heading = re.fullmatch(r"\*\*(.+)\*\*", stripped) or re.fullmatch(
            r"#{1,3}\s+(.+)", stripped
        )
        if heading:
            ensure_section(heading.group(1).strip())
            continue
        if stripped.startswith(("- ", "* ")):
            if current is None:
                ensure_section("Brief")
            current["items"].append(parse_item_line(stripped[2:]))
            continue
        if current is None:
            ensure_section("Brief")
        current["items"].append(parse_item_line(stripped))
    return [s for s in sections if s["items"]]


def severity_for(text: str) -> str | None:
    m = CVSS_RE.search(text)
    if m:
        try:
            score = float(m.group(1))
        except ValueError:
            score = None
        if score is not None:
            if score >= 9.0:
                return "Critical"
            if score >= 7.0:
                return "High"
            if score >= 4.0:
                return "Medium"
            return "Low"
    lower = text.lower()
    rules = (
        ("Critical", r"\bcritical(?:[-\s]?severity)?\b|\bseverity[:\s]+critical\b"),
        ("High", r"\bhigh[-\s]?severity\b|\bseverity[:\s]+high\b|\bhigh\s+(?:risk|score)\b"),
        ("Medium", r"\bmedium[-\s]?severity\b|\bseverity[:\s]+medium\b|\bmoderate(?:[-\s]?severity)?\b"),
        ("Low", r"\blow[-\s]?severity\b|\bseverity[:\s]+low\b"),
    )
    for label, pattern in rules:
        if re.search(pattern, lower):
            return label
    return None


def render_rich_text(text: str) -> str:
    severity = severity_for(text)
    parts: list[str] = []
    pos = 0
    for m in CVE_RE.finditer(text):
        parts.append(html.escape(text[pos:m.start()]))
        cve = m.group(0).upper()
        nvd = f"https://nvd.nist.gov/vuln/detail/{cve}"
        badge = (
            f'<a class="cve" href="{html.escape(nvd, quote=True)}" '
            f'rel="noopener noreferrer" target="_blank">'
            f'<span class="cve-id">{html.escape(cve)}</span>'
        )
        if severity:
            slug = severity.lower()
            badge += f'<span class="sev sev-{slug}">{html.escape(severity)}</span>'
        badge += "</a>"
        parts.append(badge)
        pos = m.end()
    parts.append(html.escape(text[pos:]))
    return "".join(parts)


def preview_html(sections: list[dict]) -> str:
    out: list[str] = []
    for section in sections:
        out.append(f"<h2>{html.escape(section['name'])}</h2>")
        out.append("<ul>")
        for item in section["items"]:
            body = html.escape(item["text"], quote=False)
            url = item.get("url")
            if url:
                safe = html.escape(url, quote=True)
                body = f'{body} <a href="{safe}">{html.escape(url)}</a>'
            out.append(f"<li>{body}</li>")
        out.append("</ul>")
    return "\n".join(out)


def xml_escape(s: str) -> str:
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def cdata(s: str) -> str:
    return s.replace("]]>", "]]]]><![CDATA[>")


def local_name(tag: str) -> str:
    return tag.split("}", 1)[-1]


def text_of(elem, child_name: str) -> str:
    for child in list(elem):
        if local_name(child.tag) == child_name:
            return (child.text or "").strip()
    return ""


def parse_existing_feed(feed_file: Path) -> list[dict]:
    if not feed_file.is_file():
        return []
    try:
        tree = ET.parse(feed_file)
    except ET.ParseError as exc:
        print(f"error: cannot parse {feed_file}: {exc}", file=sys.stderr)
        sys.exit(1)
    root = tree.getroot()
    channel = None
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


def date_from_item(item: dict) -> str | None:
    for value in (item.get("guid") or "", item.get("link") or ""):
        m = re.search(r"/briefs/(\d{4}-\d{2}-\d{2})", value)
        if m:
            return m.group(1)
    return None


def pubdate_for(date_str: str, existing: dict | None, now: datetime) -> str:
    if existing and existing.get("pubDate"):
        return existing["pubDate"]
    try:
        day = datetime.strptime(date_str, "%Y-%m-%d").replace(
            hour=8, minute=18, tzinfo=ISTANBUL
        )
        return format_datetime(day)
    except ValueError:
        return format_datetime(now)


def display_date(date_str: str) -> str:
    d = datetime.strptime(date_str, "%Y-%m-%d")
    return d.strftime("%A, %d %B %Y").replace(" 0", " ")


def short_date(date_str: str) -> str:
    d = datetime.strptime(date_str, "%Y-%m-%d")
    return d.strftime("%d %b %Y").lstrip("0")


def font_links() -> str:
    return f"""  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,600;12..96,700&family=JetBrains+Mono:wght@500;600&family=Plus+Jakarta+Sans:wght@400;500;600&display=swap">
  <link rel="stylesheet" href="{SITE}/assets/style.css">"""


def render_brief_page(brief: dict, prev_brief: dict | None, next_brief: dict | None) -> str:
    date = brief["date"]
    title = brief["title"]
    when = display_date(date)
    sections_html = []
    for section in brief["sections"]:
        sid = section.get("id") or "other"
        count = len(section["items"])
        noun = "item" if count == 1 else "items"
        cards = []
        for item in section["items"]:
            body = render_rich_text(item["text"])
            link = ""
            if item.get("url"):
                safe = html.escape(item["url"], quote=True)
                link = (
                    f'<a class="card-link" href="{safe}" rel="noopener noreferrer" '
                    f'target="_blank">Open link</a>'
                )
            cards.append(f'        <article class="card">\n          <p>{body}</p>\n          {link}\n        </article>')
        sections_html.append(
            f'''    <section class="brief-section sec-{html.escape(sid)}">
      <details open>
        <summary>{html.escape(section["name"])}<span class="count">{count} {noun}</span></summary>
        <div class="cards">
{chr(10).join(cards)}
        </div>
      </details>
    </section>'''
        )

    older, newer = prev_brief, next_brief
    if older:
        older_html = (
            f'<a href="{SITE}/briefs/{html.escape(older["date"], quote=True)}.html" rel="prev">'
            f'← {html.escape(short_date(older["date"]))}</a>'
        )
    else:
        older_html = '<span class="gone">← No earlier brief</span>'
    if newer:
        newer_html = (
            f'<a href="{SITE}/briefs/{html.escape(newer["date"], quote=True)}.html" rel="next">'
            f'{html.escape(short_date(newer["date"]))} →</a>'
        )
    else:
        newer_html = '<span class="gone">No later brief →</span>'
    nav = f"""    <nav class="day-nav" aria-label="Other days">
      {older_html}
      <a href="{SITE}/">All briefs</a>
      {newer_html}
    </nav>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  <meta name="description" content="Ghost Daily Brief for {html.escape(when)}.">
  <link rel="alternate" type="application/rss+xml" title="Ghost Daily Brief" href="{SITE}/feed.xml">
{font_links()}
</head>
<body>
  <a class="skip" href="{SITE}/briefs/{html.escape(date, quote=True)}.html#brief">Skip to brief</a>
  <div class="wrap">
    <header class="site-header">
      <div>
        <p class="page-kicker"><a href="{SITE}/">← All briefs</a></p>
        <p class="eyebrow">{html.escape(when)}</p>
        <div class="brief-hero">
          <h1 id="brief">{html.escape(title)}</h1>
        </div>
      </div>
      <div class="header-actions">
        <a class="btn" href="{SITE}/feed.xml">RSS feed</a>
      </div>
    </header>
{chr(10).join(sections_html)}
{nav}
    <footer class="site-footer">Public brief. Private notes stay off this site.</footer>
  </div>
</body>
</html>
"""


def load_catalog(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    if isinstance(data, list):
        return data
    return data.get("briefs") or []


def iso_now(now: datetime) -> str:
    return now.isoformat(timespec="seconds")


def write_feed(feed_path: Path, briefs: list[dict], old_items: list[dict], now: datetime) -> None:
    by_date = {}
    for item in old_items:
        d = date_from_item(item)
        if d:
            by_date[d] = item
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
        "  <channel>",
        "    <title>Ghost Daily Brief</title>",
        f"    <link>{SITE}/</link>",
        "    <description>Daily morning briefs on AI agents, AI/ML, VR, and cybersecurity.</description>",
        "    <language>en</language>",
        f"    <lastBuildDate>{xml_escape(format_datetime(now))}</lastBuildDate>",
        f'    <atom:link href="{FEED_URL}" rel="self" type="application/rss+xml"/>',
    ]
    for brief in briefs[:MAX_ITEMS]:
        date = brief["date"]
        link = f"{SITE}/briefs/{date}.html"
        guid = f"{SITE}/briefs/{date}"
        item = {
            "title": brief["title"],
            "link": link,
            "guid": guid,
            "pubDate": pubdate_for(date, by_date.get(date), now),
            "description": preview_html(brief["sections"]),
        }
        lines.extend(
            [
                "    <item>",
                f"      <title>{xml_escape(item['title'])}</title>",
                f"      <link>{xml_escape(item['link'])}</link>",
                f'      <guid isPermaLink="false">{xml_escape(item["guid"])}</guid>',
                f"      <pubDate>{xml_escape(item['pubDate'])}</pubDate>",
                f"      <description><![CDATA[{cdata(item['description'])}]]></description>",
                "    </item>",
            ]
        )
    lines.extend(["  </channel>", "</rss>", ""])
    feed_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    title = os.environ["GHOST_BRIEF_TITLE"]
    date_str = os.environ["GHOST_BRIEF_DATE"]
    md_path = Path(os.environ["GHOST_BRIEF_MD"])
    feed_path = Path(os.environ.get("GHOST_BRIEF_FEED") or ROOT / "feed.xml")
    md_text = md_path.read_text(encoding="utf-8").strip() + "\n"
    now = datetime.now(ISTANBUL)

    today = {
        "date": date_str,
        "title": title,
        "url": f"briefs/{date_str}.html",
        "sections": parse_markdown(md_text),
    }

    catalog_path = BRIEFS_DIR / "index.json"
    catalog = [b for b in load_catalog(catalog_path) if b.get("date") != date_str]

    # Pick up any other markdown briefs not already in the catalog.
    known = {date_str} | {b.get("date") for b in catalog}
    for md in sorted(BRIEFS_DIR.glob("*.md"), reverse=True):
        other_date = md.stem
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", other_date) or other_date in known:
            continue
        sections = parse_markdown(md.read_text(encoding="utf-8"))
        catalog.append(
            {
                "date": other_date,
                "title": f"Ghost Brief — {other_date}",
                "url": f"briefs/{other_date}.html",
                "sections": sections,
            }
        )
        known.add(other_date)

    catalog = [today] + catalog
    catalog.sort(key=lambda b: b["date"], reverse=True)
    catalog = catalog[:MAX_ITEMS]

    BRIEFS_DIR.mkdir(parents=True, exist_ok=True)
    payload = {"updated": iso_now(now), "briefs": catalog}
    catalog_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    # Newest-first: next (newer) is the previous index, prev (older) is the next index.
    for i, brief in enumerate(catalog):
        newer = catalog[i - 1] if i > 0 else None
        older = catalog[i + 1] if i + 1 < len(catalog) else None
        page = render_brief_page(brief, prev_brief=older, next_brief=newer)
        (BRIEFS_DIR / f"{brief['date']}.html").write_text(page, encoding="utf-8")

    old_items = parse_existing_feed(feed_path)
    write_feed(feed_path, catalog, old_items, now)

    existed = any(date_from_item(it) == date_str for it in old_items)
    action = "replaced" if existed else "added"
    print(f"{action} item for {date_str}: {title}")
    print(f"items in feed: {min(len(catalog), MAX_ITEMS)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

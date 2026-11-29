#!/usr/bin/env python3
"""Build encrypted brief pages, briefs/index.enc, feed.xml, and robots.txt."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
import sys
from datetime import datetime
from email.utils import format_datetime
from pathlib import Path
from urllib.parse import urlparse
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
ACTION_START = re.compile(
    r"^(Update|Patch|Upgrade|Block|Restrict|Apply|Run|Reboot)\b", re.IGNORECASE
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

SECTION_EMOJI = {
    "agents": "⚡",
    "aiml": "🧠",
    "vr": "🥽",
    "security": "🛡️",
    "other": "📌",
}

TRAILERS = {
    "a", "an", "the", "and", "or", "but", "of", "in", "on", "at", "to", "for",
    "from", "by", "with", "as", "into", "via", "its", "their", "his", "her",
    "than", "over", "under", "about", "is", "are", "was", "were", "be",
}
CUT_BEFORE = {
    "that", "which", "who", "when", "because", "after", "while", "including",
    "hiding", "affecting", "selling", "verified", "rated",
}

ROOT = Path(__file__).resolve().parent
REPO_BRIEFS_DIR = ROOT / "briefs"
PRIVATE_DIR = Path(os.environ.get("GHOST_BRIEFS_PRIVATE", "/workspace/ghost-briefs-private"))
PRIVATE_BRIEFS_DIR = PRIVATE_DIR / "briefs"
PASSPHRASE_PATH = Path(os.environ.get("GHOST_BRIEFS_PASSPHRASE", str(PRIVATE_DIR / "passphrase")))
KDF_ITERS = 250_000
KDF_DKLEN = 32
KDF_SALT_LEN = 16


def section_id(name: str) -> str:
    for sid, pattern in SECTION_RULES:
        if pattern.search(name):
            return sid
    return "other"


def section_emoji(section: dict) -> str:
    name = (section.get("name") or "").lower()
    if "cve" in name:
        return "⚠️"
    return SECTION_EMOJI.get(section.get("id") or "other", "📌")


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
    chunk = chunk_item(text)
    item["headline"] = chunk["headline"]
    item["parts"] = chunk["parts"]
    item["cves"] = chunk["cves"]
    item["severity"] = chunk["severity"]
    item["product"] = chunk["product"]
    item["action"] = chunk["action"]
    item["is_cve"] = chunk["is_cve"]
    if url:
        item["source"] = source_label(url)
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


def cvss_score(text: str) -> str | None:
    m = CVSS_RE.search(text)
    return m.group(1) if m else None


def source_label(url: str) -> str:
    host = (urlparse(url).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host or url


def trim_punct(s: str) -> str:
    return s.strip().rstrip(".,;:").strip()


def word_clean(w: str) -> str:
    return re.sub(r"[^A-Za-z0-9'-]+", "", w).lower()


def looks_number(w: str) -> bool:
    return bool(re.match(r"[\d,.]+$", w.strip("()[],")))


def headline_and_rest(text: str) -> tuple[str, str]:
    text = text.strip()
    m = re.match(r"^(.+?)\s*[—–]\s+(.+)$", text)
    if m and 2 <= len(m.group(1).split()) <= 8:
        return trim_punct(m.group(1)), m.group(2).strip()
    m = re.match(r"^(.{2,80}?):\s+(.+)$", text)
    if m and 2 <= len(m.group(1).split()) <= 8:
        return trim_punct(m.group(1)), m.group(2).strip()
    words = text.split()
    if len(words) <= 8:
        return trim_punct(text), ""
    idx = None
    for i, w in enumerate(words):
        if 3 <= i <= 8 and word_clean(w) in CUT_BEFORE:
            idx = i
            break
    if idx is None:
        idx = min(6, len(words))
        while idx < min(8, len(words)) and word_clean(words[idx - 1]) in TRAILERS:
            idx += 1
        while idx > 4 and word_clean(words[idx - 1]) in TRAILERS:
            idx -= 1
    # Finish a dangling number, trailing verb, or "a/an/the Adj" compound, up to 9 words.
    dangling = {"broke", "poisoned", "produce", "moves", "hit", "used", "confirmed"}
    if idx < len(words):
        if looks_number(words[idx - 1]):
            idx = min(len(words), idx + 2, 9)
        elif word_clean(words[idx - 1]) in dangling | TRAILERS:
            while idx < min(9, len(words)) and word_clean(words[idx - 1]) in dangling | TRAILERS:
                idx += 1
    if (
        idx >= 2
        and idx < len(words)
        and word_clean(words[idx - 2]) in {"a", "an", "the"}
        and words[idx - 1][:1].isupper()
    ):
        idx = min(len(words), idx + 1, 9)
    headline = trim_punct(" ".join(words[:idx]))
    rest = " ".join(words[idx:]).strip()
    return headline, rest


def split_action(text: str) -> tuple[str, str | None]:
    parts = re.split(r"(?<=\.)\s+", text.strip())
    body: list[str] = []
    action: list[str] = []
    for part in parts:
        if ACTION_START.match(part):
            action.append(part)
        else:
            body.append(part)
    return " ".join(body).strip(), (" ".join(action).strip() or None)


def product_of(text: str) -> str | None:
    m = re.search(
        r"\bin (?:the )?([A-Z0-9][^,;.]{1,60}?)(?:,|\s+(?:is|are|that|rated|via|and)\b|$)",
        text,
    )
    if not m:
        return None
    return re.sub(r"\s+", " ", m.group(1)).strip()


def cve_nickname(text: str) -> str | None:
    for m in re.finditer(r"\(([A-Za-z][A-Za-z0-9._-]{2,})\)", text):
        if not m.group(1).upper().startswith("CVSS"):
            return m.group(1)
    return None


def cve_issue(text: str) -> str | None:
    # Prefer the most serious known phrase, even if a milder one appears first.
    for pattern in (
        r"\bunauthenticated remote code execution\b",
        r"\bremote code execution\b",
        r"\bpre-auth heap overflow\b",
        r"\bheap overflow\b",
        r"\binstaller access bypass\b",
        r"\baccess bypass\b",
        r"\bauthorization bypass\b",
        r"\bXML injection\b",
    ):
        m = re.search(pattern, text, re.I)
        if m:
            return m.group(0)
    m = re.search(
        r"\b(?:is|are) (?:a |an )?(?:highly |pre-auth )?(?:critical |high )?"
        r"([a-z][a-z0-9 /-]{3,50}?)(?:,|\s+in\b|\s+that\b|\s+rated\b|\s+actively\b|\s+and\b)",
        text,
        re.I,
    )
    if not m:
        return None
    issue = trim_punct(m.group(1))
    if issue.lower() in {"highly critical", "critical", "pre-auth", "actively exploited"}:
        return None
    return issue


def cve_headline(text: str, product: str | None) -> str:
    nick = cve_nickname(text)
    issue = cve_issue(text)
    if nick and issue:
        return f"{nick} {issue}"
    if product and issue:
        return f"{product} {issue}"
    if product:
        return product
    if nick:
        return nick
    stripped = CVE_RE.sub("", text)
    stripped = re.sub(r"\([^)]*CVSS[^)]*\)", "", stripped, flags=re.I)
    stripped = re.sub(r"\s+", " ", stripped).strip(" ,;.-")
    headline, _ = headline_and_rest(stripped)
    return headline


def cve_body(text: str, product: str | None) -> str:
    t = CVE_RE.sub("", text)
    t = re.sub(r"\s*\((?:CVSS[^)]+|[A-Z][A-Za-z0-9._-]{2,})\)", "", t)
    t = re.sub(r"\s*rated CVSS\s*\d+(?:\.\d+)?\s*(?:Critical|High|Medium|Low)?", "", t, flags=re.I)
    if product:
        t = re.sub(r"\bin (?:the )?" + re.escape(product), " ", t, count=1, flags=re.I)
        t = re.sub(re.escape(product), " ", t, count=1, flags=re.I)
    t = re.sub(r"\b(?:is|are)\s+(?:a|an)\s+(?:highly\s+)?(?:critical\s+|high\s+)?", "", t, count=1, flags=re.I)
    t = re.sub(r"\s+,", ",", t)
    t = re.sub(r"\s+", " ", t).strip(" ,;.-")
    t = re.sub(r"^(?:and\s+)?(?:is|are)\s+", "", t, flags=re.I)
    t = t.strip(" ,;.-")
    return t


def sentence_case(text: str) -> str:
    if not text:
        return text
    return text[0].upper() + text[1:] if text[0].islower() else text


def body_parts(text: str) -> list[str]:
    if not text:
        return []
    parts = [p.strip() for p in re.split(r";\s+", text) if p.strip()]
    return [sentence_case(p) for p in parts]


def collect_cves(text: str) -> list[dict]:
    found = []
    for m in CVE_RE.finditer(text):
        after = text[m.end(): m.end() + 90]
        nearby = text[m.end(): m.end() + 180]
        score = None
        sm = re.search(r"^\s*\(CVSS\s*(\d+(?:\.\d+)?)", after, re.I)
        if not sm:
            sm = re.search(r"rated CVSS\s*(\d+(?:\.\d+)?)", nearby, re.I)
        if sm:
            score = sm.group(1)
        found.append({"id": m.group(0).upper(), "cvss": score})
    if len(found) == 1 and not found[0]["cvss"]:
        found[0]["cvss"] = cvss_score(text)
    return found


def chunk_item(text: str) -> dict:
    cves = collect_cves(text)
    is_cve = bool(cves)
    raw_body, action = split_action(text)
    product = product_of(text) if is_cve else None
    if is_cve:
        headline = cve_headline(text, product)
        parts = body_parts(cve_body(raw_body, product))
        # Drop a body part that merely restates the headline.
        trimmed = []
        issue = cve_issue(text) or ""
        head_l = re.sub(r"[^a-z0-9 ]", "", headline.lower())
        issue_l = re.sub(r"[^a-z0-9 ]", "", issue.lower())
        for part in parts:
            pl = re.sub(r"[^a-z0-9 ]", "", part.lower())
            if pl == head_l or (issue_l and pl == issue_l):
                continue
            # Strip a leading restatement of the issue, keep the extra context.
            if issue and part.lower().startswith(issue.lower()):
                part = sentence_case(part[len(issue):].lstrip(" ,;.-"))
                if not part:
                    continue
            if len(pl.split()) <= 3:
                continue
            trimmed.append(part)
        parts = trimmed
    else:
        headline, rest = headline_and_rest(raw_body or text)
        parts = body_parts(rest)
        action = None
    return {
        "headline": headline,
        "parts": parts,
        "cves": cves,
        "severity": severity_for(text) if is_cve else None,
        "product": product,
        "action": action,
        "is_cve": is_cve,
    }


def cve_anchor(cve_id: str) -> str:
    nvd = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    return (
        f'<a class="cve" href="{html.escape(nvd, quote=True)}" '
        f'rel="noopener noreferrer" target="_blank">'
        f'<span class="cve-id">{html.escape(cve_id)}</span></a>'
    )


def render_card(item: dict) -> str:
    chunk = chunk_item(item["text"])
    blocks: list[str] = [f'          <h3 class="card-headline">{html.escape(chunk["headline"], quote=False)}</h3>']
    if chunk["is_cve"]:
        pills = ['          <div class="pills">']
        for cve in chunk["cves"]:
            pills.append(f"            {cve_anchor(cve['id'])}")
        if chunk["severity"]:
            slug = chunk["severity"].lower()
            label = chunk["severity"]
            scores = [c["cvss"] for c in chunk["cves"] if c.get("cvss")]
            if scores:
                # Unique, keep order
                seen = []
                for s in scores:
                    if s not in seen:
                        seen.append(s)
                label = f"{label} · CVSS {' / '.join(seen)}"
            pills.append(
                f'            <span class="sev sev-{html.escape(slug)}">{html.escape(label)}</span>'
            )
        if chunk["product"]:
            pills.append(
                f'            <span class="pill pill-product">{html.escape(chunk["product"], quote=False)}</span>'
            )
        pills.append("          </div>")
        blocks.append("\n".join(pills))
    if chunk["parts"]:
        body = ['          <div class="card-body">']
        if len(chunk["parts"]) == 1:
            body.append(f'            <p>{html.escape(chunk["parts"][0], quote=False)}</p>')
        else:
            body.append(f'            <p>{html.escape(chunk["parts"][0], quote=False)}</p>')
            body.append('            <ul class="sub">')
            for part in chunk["parts"][1:]:
                body.append(f"              <li>{html.escape(part, quote=False)}</li>")
            body.append("            </ul>")
        body.append("          </div>")
        blocks.append("\n".join(body))
    if chunk["action"]:
        blocks.append(
            "          <p class=\"action\"><span class=\"action-label\">Action:</span> "
            f"{html.escape(chunk['action'], quote=False)}</p>"
        )
    if item.get("url"):
        safe = html.escape(item["url"], quote=True)
        label = html.escape(source_label(item["url"]))
        blocks.append(
            f'          <a class="card-link" href="{safe}" rel="noopener noreferrer" '
            f'target="_blank">{label} ↗</a>'
        )
    return "        <article class=\"card\">\n" + "\n".join(blocks) + "\n        </article>"


def preview_item(item: dict) -> str:
    chunk = chunk_item(item["text"])
    bits = [f"<strong>{html.escape(chunk['headline'], quote=False)}</strong>"]
    if chunk["is_cve"]:
        for cve in chunk["cves"]:
            nvd = f"https://nvd.nist.gov/vuln/detail/{cve['id']}"
            line = f'<a href="{html.escape(nvd, quote=True)}" rel="nofollow noreferrer">{html.escape(cve["id"])}</a>'
            bits.append(line)
        if chunk["severity"]:
            scores = [c["cvss"] for c in chunk["cves"] if c.get("cvss")]
            seen = []
            for s in scores:
                if s not in seen:
                    seen.append(s)
            sev = chunk["severity"]
            if seen:
                sev = f"{sev} (CVSS {' / '.join(seen)})"
            bits.append(html.escape(sev))
        if chunk["product"]:
            bits.append(html.escape(chunk["product"], quote=False))
    for part in chunk["parts"]:
        bits.append(html.escape(part, quote=False))
    if chunk["action"]:
        bits.append("Action: " + html.escape(chunk["action"], quote=False))
    if item.get("url"):
        safe = html.escape(item["url"], quote=True)
        label = html.escape(source_label(item["url"]))
        bits.append(f'<a href="{safe}" rel="nofollow noreferrer">{label} →</a>')
    return "<br>".join(bits)


def preview_html(brief: dict) -> str:
    page = f"{SITE}/briefs/{brief['date']}.html"
    out = [f'<p><a href="{html.escape(page, quote=True)}">Open styled brief →</a></p>']
    for section in brief["sections"]:
        emoji = section_emoji(section)
        out.append(f"<h3>{emoji} {html.escape(section['name'])}</h3>")
        out.append("<ul>")
        for item in section["items"]:
            out.append(f"<li>{preview_item(item)}</li>")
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






def load_passphrase() -> bytes:
    if not PASSPHRASE_PATH.is_file():
        print(
            f"error: passphrase file missing ({PASSPHRASE_PATH}); refusing to generate",
            file=sys.stderr,
        )
        sys.exit(1)
    material = PASSPHRASE_PATH.read_bytes().rstrip(b"\r\n")
    if not material:
        print("error: passphrase file is empty; refusing to generate", file=sys.stderr)
        sys.exit(1)
    return material


def load_or_create_kdf() -> dict:
    path = ROOT / "assets" / "kdf.json"
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"error: cannot parse {path}: {exc}", file=sys.stderr)
            sys.exit(1)
        if not data.get("salt") or not data.get("iter"):
            print(f"error: {path} is missing salt or iter", file=sys.stderr)
            sys.exit(1)
        return data
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "v": 1,
        "kdf": "PBKDF2-SHA256",
        "iter": KDF_ITERS,
        "dklen": KDF_DKLEN,
        "cipher": "AES-256-CTR",
        "salt": base64.b64encode(os.urandom(KDF_SALT_LEN)).decode("ascii"),
    }
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def derive_key(material: bytes, kdf: dict) -> bytes:
    salt = base64.b64decode(kdf["salt"])
    iters = int(kdf["iter"])
    dklen = int(kdf.get("dklen") or KDF_DKLEN)
    return hashlib.pbkdf2_hmac("sha256", material, salt, iters, dklen=dklen)


def encrypt_text(text: str | None, key: bytes) -> str | None:
    if text is None:
        return None
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    iv = os.urandom(16)
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    ct = enc.update(text.encode("utf-8")) + enc.finalize()
    return base64.b64encode(iv + ct).decode("ascii")


def encrypt_item(item: dict, key: bytes) -> dict:
    out: dict = {"is_cve": bool(item.get("is_cve"))}
    for field in ("headline", "text", "action", "product", "severity", "url", "source"):
        if field in item and item[field] is not None:
            out[field] = encrypt_text(str(item[field]), key)
    if item.get("parts"):
        out["parts"] = [encrypt_text(str(part), key) for part in item["parts"]]
    if item.get("cves"):
        cves = []
        for cve in item["cves"]:
            row = {}
            if cve.get("id"):
                row["id"] = encrypt_text(str(cve["id"]), key)
            if cve.get("cvss") is not None:
                row["cvss"] = encrypt_text(str(cve["cvss"]), key)
            cves.append(row)
        out["cves"] = cves
    return out


def encrypt_brief(brief: dict, key: bytes) -> dict:
    sections = []
    for section in brief.get("sections") or []:
        sections.append(
            {
                "id": section.get("id") or "other",
                "name": encrypt_text(section.get("name") or "", key),
                "items": [encrypt_item(item, key) for item in (section.get("items") or [])],
            }
        )
    return {
        "date": brief["date"],
        "title": encrypt_text(brief.get("title") or "", key),
        "sections": sections,
    }


def encrypt_payload(kind: str, data: dict, key: bytes) -> dict:
    if kind == "archive":
        return {
            "page": "archive",
            "title": encrypt_text(data.get("title") or "Ghost Daily Brief", key),
            "updated": data.get("updated"),
            "briefs": [encrypt_brief(b, key) for b in data.get("briefs") or []],
        }
    prev = data.get("prev")
    nxt = data.get("next")
    return {
        "page": "brief",
        "title": encrypt_text(data.get("title") or "", key),
        "brief": encrypt_brief(data["brief"], key),
        "prev": (
            {"date": prev["date"], "title": encrypt_text(prev.get("title") or "", key)}
            if prev
            else None
        ),
        "next": (
            {"date": nxt["date"], "title": encrypt_text(nxt.get("title") or "", key)}
            if nxt
            else None
        ),
    }


def font_links() -> str:
    return (
        '  <link rel="preconnect" href="https://fonts.googleapis.com">\n'
        '  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n'
        '  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,600;12..96,700&family=JetBrains+Mono:wght@500;600&family=Plus+Jakarta+Sans:wght@400;500;600&display=swap">\n'
    )


def shell_html(payload: dict, kdf: dict) -> str:
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    kdf_json = json.dumps(kdf, ensure_ascii=False, separators=(",", ":"))
    css = f"{SITE}/assets/style.css"
    boot_js = f"{SITE}/assets/boot.js"
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "  <title>•••</title>\n"
        '  <meta name="robots" content="noindex,nofollow,noarchive,nosnippet,noimageindex">\n'
        '  <meta name="googlebot" content="noindex,nofollow,noarchive,nosnippet,noimageindex">\n'
        '  <meta name="referrer" content="no-referrer">\n'
        '  <link rel="alternate" type="application/rss+xml" title="RSS" '
        f'href="{html.escape(FEED_URL, quote=True)}">\n'
        f"{font_links()}"
        f'  <link rel="stylesheet" href="{html.escape(css, quote=True)}">\n'
        "</head>\n"
        "<body>\n"
        '  <div id="gate"></div>\n'
        '  <div id="loader" class="loader" role="status" aria-live="polite">\n'
        '    <p class="loader-mark">•••</p>\n'
        '    <p class="loader-text">decrypting…</p>\n'
        "  </div>\n"
        '  <div id="app" hidden></div>\n'
        '  <script type="application/json" id="kdf">'
        f"{html.escape(kdf_json, quote=False)}</script>\n"
        '  <script type="application/json" id="payload">'
        f"{html.escape(body, quote=False)}</script>\n"
        f'  <script src="{html.escape(boot_js, quote=True)}"></script>\n'
        '  <noscript><p class="loader-text">This page needs JavaScript.</p></noscript>\n'
        "</body>\n"
        "</html>\n"
    )


def write_robots(path: Path) -> None:
    path.write_text("User-agent: *\nDisallow: /\n", encoding="utf-8")


def strip_plaintext_sources() -> None:
    for md in REPO_BRIEFS_DIR.glob("*.md"):
        md.unlink()
    leftover = REPO_BRIEFS_DIR / "index.json"
    if leftover.exists():
        leftover.unlink()
    stale_key = ROOT / "assets" / "k.js"
    if stale_key.exists():
        stale_key.unlink()


def feed_blocks(brief: dict, key: bytes) -> str:
    blocks = [encrypt_text(brief.get("title") or "", key)]
    for section in brief.get("sections") or []:
        if section.get("name"):
            blocks.append(encrypt_text(section["name"], key))
        for item in section.get("items") or []:
            for field in ("headline", "text", "action", "product", "severity", "url", "source"):
                if item.get(field):
                    blocks.append(encrypt_text(str(item[field]), key))
            for part in item.get("parts") or []:
                blocks.append(encrypt_text(str(part), key))
            for cve in item.get("cves") or []:
                if cve.get("id"):
                    blocks.append(encrypt_text(str(cve["id"]), key))
    return "<br>\n".join(html.escape(b) for b in blocks if b)


def write_feed(feed_file: Path, briefs: list[dict], now: datetime, key: bytes) -> None:
    existing = parse_existing_feed(feed_file)
    existing_by_date = {}
    for item in existing:
        d = date_from_item(item)
        if d:
            existing_by_date[d] = item
    kept = briefs[:MAX_ITEMS]
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
        "  <channel>",
        "    <title>•••</title>",
        f"    <link>{xml_escape(SITE)}/</link>",
        "    <description>•••</description>",
        "    <language>en</language>",
        f"    <lastBuildDate>{xml_escape(format_datetime(now))}</lastBuildDate>",
        f'    <atom:link href="{xml_escape(FEED_URL)}" rel="self" type="application/rss+xml"/>',
    ]
    for brief in kept:
        date = brief["date"]
        page = f"{SITE}/briefs/{date}.html"
        guid = f"{SITE}/briefs/{date}"
        pub = pubdate_for(date, existing_by_date.get(date), now)
        title = encrypt_text(brief.get("title") or "", key)
        desc = feed_blocks(brief, key)
        lines += [
            "    <item>",
            f"      <title>{xml_escape(title)}</title>",
            f"      <link>{xml_escape(page)}</link>",
            f'      <guid isPermaLink="false">{xml_escape(guid)}</guid>',
            f"      <pubDate>{xml_escape(pub)}</pubDate>",
            f"      <description><![CDATA[{cdata(desc)}]]></description>",
            "    </item>",
        ]
    lines += ["  </channel>", "</rss>", ""]
    feed_file.write_text("\n".join(lines), encoding="utf-8")


def neighbors(briefs: list[dict], date: str) -> tuple[dict | None, dict | None]:
    dates = [b["date"] for b in briefs]
    try:
        i = dates.index(date)
    except ValueError:
        return None, None
    newer = briefs[i - 1] if i > 0 else None
    older = briefs[i + 1] if i + 1 < len(briefs) else None

    def slim(b: dict | None) -> dict | None:
        if not b:
            return None
        return {"date": b["date"], "title": b["title"]}

    return slim(older), slim(newer)


def load_briefs() -> dict[str, dict]:
    PRIVATE_BRIEFS_DIR.mkdir(parents=True, exist_ok=True)
    found: dict[str, dict] = {}
    for md in sorted(PRIVATE_BRIEFS_DIR.glob("*.md")):
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}\.md", md.name):
            continue
        date = md.stem
        text = md.read_text(encoding="utf-8")
        found[date] = {
            "date": date,
            "title": f"Ghost Brief — {date}",
            "sections": parse_markdown(text),
        }
    env_md = os.environ.get("GHOST_BRIEF_MD")
    if env_md:
        md_path = Path(env_md)
        if not md_path.is_file():
            print(f"error: markdown file not found: {md_path}", file=sys.stderr)
            sys.exit(1)
        date = os.environ.get("GHOST_BRIEF_DATE") or md_path.stem
        title = os.environ.get("GHOST_BRIEF_TITLE") or f"Ghost Brief — {date}"
        found[date] = {
            "date": date,
            "title": title,
            "sections": parse_markdown(md_path.read_text(encoding="utf-8")),
        }
    return found


def main() -> None:
    material = load_passphrase()
    kdf = load_or_create_kdf()
    key = derive_key(material, kdf)
    now = datetime.now(ISTANBUL)
    by_date = load_briefs()
    if not by_date:
        print(
            f"error: no briefs found in {PRIVATE_BRIEFS_DIR}",
            file=sys.stderr,
        )
        sys.exit(1)
    briefs = [by_date[d] for d in sorted(by_date, reverse=True)]

    assets = ROOT / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    REPO_BRIEFS_DIR.mkdir(parents=True, exist_ok=True)
    write_robots(ROOT / "robots.txt")

    catalog_plain = {
        "title": "Ghost Daily Brief",
        "updated": now.isoformat(timespec="seconds"),
        "briefs": briefs,
    }
    catalog = encrypt_payload("archive", catalog_plain, key)
    (REPO_BRIEFS_DIR / "index.enc").write_text(
        json.dumps(catalog, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    (ROOT / "index.html").write_text(shell_html(catalog, kdf), encoding="utf-8")

    keep_html = {f"{b['date']}.html" for b in briefs}
    for html_path in REPO_BRIEFS_DIR.glob("*.html"):
        if html_path.name not in keep_html:
            html_path.unlink()

    for brief in briefs:
        older, newer = neighbors(briefs, brief["date"])
        payload = encrypt_payload(
            "brief",
            {"title": brief["title"], "brief": brief, "prev": older, "next": newer},
            key,
        )
        page = REPO_BRIEFS_DIR / f"{brief['date']}.html"
        page.write_text(shell_html(payload, kdf), encoding="utf-8")

    feed_file = Path(os.environ.get("GHOST_BRIEF_FEED") or (ROOT / "feed.xml"))
    write_feed(feed_file, briefs, now, key)
    strip_plaintext_sources()
    print(f"Wrote {len(briefs)} field-encrypted brief(s), index.enc, feed, and robots.txt")


if __name__ == "__main__":
    main()

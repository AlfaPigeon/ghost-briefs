(() => {
  const SITE = "https://alfapigeon.github.io/ghost-briefs";
  const FEED = `${SITE}/feed.xml`;
  const COOKIE = "gb_key";
  const COOKIE_MAX = 60 * 60 * 24 * 365;
  const GLYPHS =
    "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789+×#*~░▒▓█▄▀■□▪▫●○◆◇▲△▶";

  const SECTION_LABEL = {
    agents: "Agents",
    aiml: "AI/ML",
    vr: "VR",
    security: "Security",
    other: "Other",
  };

  const SECTION_EMOJI = {
    agents: "⚡",
    aiml: "🧠",
    vr: "🥽",
    security: "🛡️",
    other: "📌",
  };

  const b64toBytes = (s) => {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  };

  const bytesToB64 = (bytes) => {
    let s = "";
    for (let i = 0; i < bytes.length; i += 1) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  };

  const cookiePath = () =>
    location.pathname.startsWith("/ghost-briefs") ? "/ghost-briefs/" : "/";

  const readCookie = () => {
    const parts = document.cookie.split(";");
    for (const part of parts) {
      const [k, ...rest] = part.trim().split("=");
      if (k === COOKIE) return rest.join("=");
    }
    return "";
  };

  const writeCookie = (value) => {
    const secure = location.protocol === "https:" ? "; Secure" : "";
    document.cookie =
      `${COOKIE}=${value}; Path=${cookiePath()}; Max-Age=${COOKIE_MAX}; SameSite=Strict${secure}`;
  };

  const clearCookie = () => {
    const secure = location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${COOKIE}=; Path=${cookiePath()}; Max-Age=0; SameSite=Strict${secure}`;
  };

  const scramble = (bytes) => {
    let out = "";
    for (let i = 0; i < bytes.length; i += 1) out += GLYPHS[bytes[i] % GLYPHS.length];
    return out || "••••";
  };

  const asText = (bytes) => {
    try {
      const dec = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(dec)) return scramble(bytes);
      return dec;
    } catch {
      return scramble(bytes);
    }
  };

  const readKdf = () => {
    const raw = document.getElementById("kdf")?.textContent || "";
    return JSON.parse(raw);
  };

  const deriveBits = async (pass, kdf) => {
    const salt = b64toBytes(kdf.salt);
    const iter = Number(kdf.iter) || 250000;
    const material = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(pass),
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    return new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-256", salt, iterations: iter },
        material,
        256
      )
    );
  };

  const importAes = (raw) =>
    crypto.subtle.importKey("raw", raw, { name: "AES-CTR" }, false, ["decrypt"]);

  const decryptBlob = async (blob, aesKey) => {
    if (blob == null || blob === "") return "";
    if (typeof blob !== "string") return "";
    try {
      const data = b64toBytes(blob);
      if (data.length < 16) return scramble(data);
      const iv = data.slice(0, 16);
      const ct = data.slice(16);
      const pt = new Uint8Array(
        await crypto.subtle.decrypt({ name: "AES-CTR", counter: iv, length: 128 }, aesKey, ct)
      );
      return asText(pt);
    } catch {
      try {
        return scramble(b64toBytes(blob));
      } catch {
        return scramble(new TextEncoder().encode(blob));
      }
    }
  };

  const decItem = async (item, key) => {
    const parts = await Promise.all((item.parts || []).map((p) => decryptBlob(p, key)));
    const cves = await Promise.all(
      (item.cves || []).map(async (cve) => ({
        id: await decryptBlob(cve.id, key),
        cvss: cve.cvss != null ? await decryptBlob(cve.cvss, key) : null,
      }))
    );
    return {
      is_cve: !!item.is_cve,
      headline: await decryptBlob(item.headline, key),
      text: await decryptBlob(item.text, key),
      parts,
      action: await decryptBlob(item.action, key),
      product: await decryptBlob(item.product, key),
      severity: await decryptBlob(item.severity, key),
      url: await decryptBlob(item.url, key),
      source: await decryptBlob(item.source, key),
      cves,
    };
  };

  const decBrief = async (brief, key) => ({
    date: brief.date,
    title: await decryptBlob(brief.title, key),
    sections: await Promise.all(
      (brief.sections || []).map(async (section) => ({
        id: section.id || "other",
        name: await decryptBlob(section.name, key),
        items: await Promise.all((section.items || []).map((item) => decItem(item, key))),
      }))
    ),
  });

  const decNeighbor = async (row, key) => {
    if (!row) return null;
    return { date: row.date, title: await decryptBlob(row.title, key) };
  };

  const el = (tag, attrs, ...children) => {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === false || v == null) continue;
        if (k === "class") node.className = v;
        else if (k === "hidden") node.hidden = !!v;
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, v === true ? "" : String(v));
      }
    }
    for (const child of children.flat()) {
      if (child == null || child === false) continue;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return node;
  };

  const safeHref = (url) => typeof url === "string" && url.startsWith("https://") ? url : null;

  const outboundOrSpan = (href, className, text) => {
    const ok = safeHref(href);
    if (ok) {
      return el(
        "a",
        { class: className || "", href: ok, rel: "nofollow noreferrer noopener", target: "_blank" },
        text
      );
    }
    return el("span", { class: (className || "") + " dead-link" }, text || href || "");
  };

  const formatDay = (iso, style) => {
    if (!iso || !/^\d{4}-\d{2}-\d{2}$/.test(iso)) return iso || "";
    const [y, m, d] = iso.split("-").map(Number);
    const date = new Date(Date.UTC(y, m - 1, d));
    const opts =
      style === "short"
        ? { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }
        : {
            weekday: style === "long" ? "long" : style === "teaser" ? "short" : "short",
            day: "numeric",
            month: style === "long" ? "long" : "short",
            year: "numeric",
            timeZone: "UTC",
          };
    return new Intl.DateTimeFormat("en-GB", opts).format(date);
  };

  const sectionEmoji = (section) => {
    const name = (section.name || "").toLowerCase();
    if (name.includes("cve")) return "⚠️";
    return SECTION_EMOJI[section.id || "other"] || "📌";
  };

  const bindToggles = (root) => {
    const sections = [...root.querySelectorAll("details.section-toggle")];
    const btn = root.querySelector("#toggle-all");
    const sync = (block) => {
      const summary = block.querySelector("summary");
      if (summary) summary.setAttribute("aria-expanded", block.open ? "true" : "false");
    };
    const refresh = () => {
      if (!btn || !sections.length) return;
      const allOpen = sections.every((block) => block.open);
      btn.textContent = allOpen ? "Collapse all" : "Expand all";
      btn.setAttribute("aria-pressed", allOpen ? "true" : "false");
    };
    sections.forEach((block) => {
      sync(block);
      block.addEventListener("toggle", () => {
        sync(block);
        refresh();
      });
    });
    if (btn && sections.length) {
      btn.addEventListener("click", () => {
        const allOpen = sections.every((block) => block.open);
        sections.forEach((block) => {
          block.open = !allOpen;
          sync(block);
        });
        refresh();
      });
      refresh();
    }
  };

  const renderCard = (item) => {
    const card = el("article", { class: "card" });
    card.append(el("h3", { class: "card-headline" }, item.headline || item.text || ""));

    if (item.is_cve) {
      const pills = el("div", { class: "pills" });
      for (const cve of item.cves || []) {
        const id = cve.id || "";
        const nvd = /^CVE-\d{4}-\d{4,7}$/i.test(id)
          ? `https://nvd.nist.gov/vuln/detail/${id}`
          : "";
        const node = outboundOrSpan(nvd, "cve", "");
        node.append(el("span", { class: "cve-id" }, id));
        pills.append(node);
      }
      if (item.severity) {
        const known = ["critical", "high", "medium", "low"];
        const slug = known.includes(String(item.severity).toLowerCase())
          ? String(item.severity).toLowerCase()
          : "unknown";
        let label = item.severity;
        const scores = [...new Set((item.cves || []).map((c) => c.cvss).filter(Boolean))];
        if (scores.length) label = `${label} · CVSS ${scores.join(" / ")}`;
        pills.append(el("span", { class: `sev sev-${slug}` }, label));
      }
      if (item.product) {
        pills.append(el("span", { class: "pill pill-product" }, item.product));
      }
      card.append(pills);
    }

    const parts = item.parts || [];
    if (parts.length) {
      const body = el("div", { class: "card-body" });
      body.append(el("p", {}, parts[0]));
      if (parts.length > 1) {
        const ul = el("ul", { class: "sub" });
        for (const part of parts.slice(1)) ul.append(el("li", {}, part));
        body.append(ul);
      }
      card.append(body);
    }

    if (item.action) {
      card.append(
        el("p", { class: "action" }, el("span", { class: "action-label" }, "Action:"), " ", item.action)
      );
    }

    if (item.url || item.source) {
      const label = `${item.source || item.url || ""} ↗`;
      card.append(outboundOrSpan(item.url, "card-link", label));
    }
    return card;
  };

  const renderBrief = (data) => {
    const brief = data.brief || data;
    const date = brief.date;
    const title = brief.title || `•••`;
    const older = data.prev || null;
    const newer = data.next || null;
    const wrap = el("div", { class: "wrap" });

    wrap.append(
      el(
        "header",
        { class: "site-header" },
        el(
          "div",
          {},
          el("p", { class: "page-kicker" }, el("a", { href: `${SITE}/` }, "← All briefs")),
          el("p", { class: "eyebrow" }, formatDay(date, "long")),
          el("div", { class: "brief-hero" }, el("h1", { id: "brief" }, title))
        ),
        el("div", { class: "header-actions" }, el("a", { class: "btn", href: FEED }, "RSS feed"))
      )
    );

    wrap.append(
      el(
        "div",
        { class: "section-toolbar" },
        el(
          "button",
          { type: "button", class: "btn btn-ghost", id: "toggle-all", "aria-pressed": "true" },
          "Collapse all"
        )
      )
    );

    for (const section of brief.sections || []) {
      const sid = section.id || "other";
      const count = (section.items || []).length;
      const noun = count === 1 ? "item" : "items";
      const cards = el("div", { class: "cards" }, ...(section.items || []).map(renderCard));
      const details = el("details", { class: "section-toggle", open: true });
      details.append(
        el(
          "summary",
          { class: "section-toggle-btn", "aria-expanded": "true" },
          el("span", { class: "section-icon", "aria-hidden": "true" }, sectionEmoji(section)),
          el("span", { class: "section-name" }, section.name || SECTION_LABEL[sid] || sid),
          el("span", { class: "count" }, `${count} ${noun}`),
          el("span", { class: "chevron", "aria-hidden": "true" })
        ),
        cards
      );
      wrap.append(el("section", { class: `brief-section sec-${sid}` }, details));
    }

    const olderLink = older
      ? el("a", { href: `${SITE}/briefs/${older.date}.html`, rel: "prev" }, `← ${formatDay(older.date, "short")}`)
      : el("span", { class: "gone" }, "← No earlier brief");
    const newerLink = newer
      ? el("a", { href: `${SITE}/briefs/${newer.date}.html`, rel: "next" }, `${formatDay(newer.date, "short")} →`)
      : el("span", { class: "gone" }, "No later brief →");

    wrap.append(
      el(
        "nav",
        { class: "day-nav", "aria-label": "Other days" },
        olderLink,
        el("a", { href: `${SITE}/` }, "All briefs"),
        newerLink
      )
    );
    wrap.append(el("footer", { class: "site-footer" }, "Private notes stay off this site."));

    const skip = el("a", { class: "skip", href: `${SITE}/briefs/${date}.html#brief` }, "Skip to brief");
    const frag = document.createDocumentFragment();
    frag.append(skip, wrap);
    bindToggles(wrap);
    return { title, node: frag };
  };

  const haystack = (brief) => {
    const bits = [brief.title, brief.date];
    for (const section of brief.sections || []) {
      bits.push(section.name, section.id);
      for (const item of section.items || []) {
        bits.push(item.headline || "", item.text || "", item.url || "", ...(item.parts || []));
      }
    }
    return bits.join(" ").toLowerCase();
  };

  const renderArchive = (data) => {
    const briefs = Array.isArray(data) ? data : data.briefs || [];
    const wrap = el("div", { class: "wrap" });
    const archive = el("main", { id: "archive", class: "archive" });
    const empty = el("p", { class: "empty", id: "empty", hidden: true }, "No briefs match that search or filter.");
    const errorBox = el("p", { class: "error", id: "error", hidden: true });
    const meta = el("p", { class: "results-meta", id: "results-meta" });
    const copyBtn = el("button", { type: "button", class: "btn", id: "rss-copy" }, "Subscribe · RSS");

    wrap.append(
      el(
        "header",
        { class: "site-header" },
        el(
          "div",
          {},
          el("p", { class: "eyebrow" }, "Morning brief"),
          el("h1", {}, data.title || "•••"),
          el("p", { class: "lede" }, "Collected each morning. Private notes stay off this site.")
        ),
        el(
          "div",
          { class: "header-actions" },
          copyBtn,
          el("a", { class: "btn btn-ghost", href: FEED }, "Open feed")
        )
      )
    );

    const search = el("input", {
      class: "search",
      type: "search",
      id: "search",
      placeholder: "Search briefs…",
      autocomplete: "off",
    });
    const chips = [
      el("button", { type: "button", class: "chip chip-all", "data-filter": "all", "aria-pressed": "true" }, "All"),
      el("button", { type: "button", class: "chip", "data-filter": "agents", "aria-pressed": "false" }, "Agents"),
      el("button", { type: "button", class: "chip", "data-filter": "aiml", "aria-pressed": "false" }, "AI/ML"),
      el("button", { type: "button", class: "chip", "data-filter": "vr", "aria-pressed": "false" }, "VR"),
      el("button", { type: "button", class: "chip", "data-filter": "security", "aria-pressed": "false" }, "Security"),
    ];
    wrap.append(
      el(
        "div",
        { class: "toolbar" },
        el("label", { class: "visually-hidden", for: "search" }, "Search briefs"),
        search,
        el("div", { class: "chips", role: "group", "aria-label": "Filter by section" }, ...chips)
      )
    );
    wrap.append(meta, errorBox, archive, empty);
    wrap.append(el("footer", { class: "site-footer" }, "Private notes stay off this site."));

    const selectedFilters = () =>
      chips
        .filter((c) => c.dataset.filter !== "all" && c.getAttribute("aria-pressed") === "true")
        .map((c) => c.dataset.filter);

    const paint = () => {
      const q = (search.value || "").trim().toLowerCase();
      const filters = selectedFilters();
      const shown = briefs.filter((brief) => {
        if (q && !haystack(brief).includes(q)) return false;
        if (filters.length) {
          const ids = [...new Set((brief.sections || []).map((s) => s.id || "other"))];
          if (!filters.some((id) => ids.includes(id))) return false;
        }
        return true;
      });
      const noun = shown.length === 1 ? "brief" : "briefs";
      meta.textContent =
        shown.length === briefs.length
          ? `${shown.length} ${noun}`
          : `${shown.length} of ${briefs.length} ${noun}`;
      archive.replaceChildren();
      if (!shown.length) {
        empty.hidden = false;
        return;
      }
      empty.hidden = true;
      for (const brief of shown) {
        const a = el("a", { class: "brief-teaser", href: `${SITE}/briefs/${brief.date}.html` });
        a.append(el("p", { class: "teaser-date" }, formatDay(brief.date, "teaser")));
        a.append(el("h2", {}, brief.title || "•••"));
        const chipWrap = el("div", { class: "teaser-chips" });
        for (const section of brief.sections || []) {
          const id = section.id || "other";
          const n = (section.items || []).length;
          chipWrap.append(
            el("span", { class: `tag tag-${id}` }, `${section.name || SECTION_LABEL[id] || id} ${n}`)
          );
        }
        if (chipWrap.childElementCount) a.append(chipWrap);
        const first = (brief.sections || []).flatMap((s) => s.items || [])[0];
        if (first && (first.headline || first.text)) {
          a.append(el("p", { class: "teaser-lead" }, first.headline || first.text));
        }
        archive.append(a);
      }
    };

    search.addEventListener("input", paint);
    for (const chip of chips) {
      chip.addEventListener("click", () => {
        if (chip.dataset.filter === "all") {
          chips.forEach((c) => c.setAttribute("aria-pressed", c.dataset.filter === "all" ? "true" : "false"));
        } else {
          const on = chip.getAttribute("aria-pressed") === "true";
          chip.setAttribute("aria-pressed", on ? "false" : "true");
          const any = selectedFilters().length > 0;
          chips.find((c) => c.dataset.filter === "all")?.setAttribute("aria-pressed", any ? "false" : "true");
        }
        paint();
      });
    }
    paint();

    copyBtn.addEventListener("click", async () => {
      const original = copyBtn.textContent;
      try {
        await navigator.clipboard.writeText(FEED);
        copyBtn.textContent = "Copied feed link";
        copyBtn.classList.add("is-copied");
      } catch {
        window.prompt("Copy the RSS feed link:", FEED);
        copyBtn.textContent = "Feed link ready";
      }
      window.setTimeout(() => {
        copyBtn.textContent = original;
        copyBtn.classList.remove("is-copied");
      }, 2000);
    });

    const skip = el("a", { class: "skip", href: "#archive" }, "Skip to briefs");
    const frag = document.createDocumentFragment();
    frag.append(skip, wrap);
    return { title: data.title || "•••", node: frag };
  };

  // ---- gate + boot ----
  let rawPayload = null;
  let kdf = null;
  let gateOpen = false;

  const cleanUnlock = async (data, aesKey) => {
    if ((data.page || (data.briefs ? "archive" : "brief")) === "archive") {
      return {
        page: "archive",
        title: await decryptBlob(data.title, aesKey),
        updated: data.updated,
        briefs: await Promise.all((data.briefs || []).map((b) => decBrief(b, aesKey))),
      };
    }
    return {
      page: "brief",
      title: await decryptBlob(data.title, aesKey),
      brief: await decBrief(data.brief || data, aesKey),
      prev: await decNeighbor(data.prev, aesKey),
      next: await decNeighbor(data.next, aesKey),
    };
  };

  const paintGate = (hasCookie) => {
    const host = document.getElementById("gate");
    if (!host) return;
    host.replaceChildren();
    const bar = el("div", { class: "gate-bar" });
    const showForm = gateOpen || !hasCookie;
    if (!showForm) {
      bar.append(
        el(
          "button",
          { type: "button", class: "gate-change", id: "gate-change" },
          "🔑 change key"
        )
      );
    } else {
      const input = el("input", {
        type: "password",
        class: "gate-input",
        id: "gate-key",
        name: "gate-key",
        placeholder: "Enter key",
        autocomplete: "off",
        spellcheck: "false",
        "aria-label": "Decryption key",
      });
      const unlock = el("button", { type: "submit", class: "btn", id: "gate-unlock" }, "Unlock");
      const form = el("form", { class: "gate-form", id: "gate-form" }, input, unlock);
      bar.append(form);
      if (hasCookie) {
        bar.append(
          el("button", { type: "button", class: "gate-forget", id: "gate-forget" }, "Forget key")
        );
      }
    }
    host.append(bar);

    host.querySelector("#gate-change")?.addEventListener("click", () => {
      gateOpen = true;
      paintGate(true);
      host.querySelector("#gate-key")?.focus();
    });
    host.querySelector("#gate-forget")?.addEventListener("click", async () => {
      clearCookie();
      gateOpen = true;
      await renderWithRaw(new Uint8Array(0), true);
    });
    host.querySelector("#gate-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const value = host.querySelector("#gate-key")?.value || "";
      const bits = await deriveBits(value, kdf);
      writeCookie(bytesToB64(bits));
      gateOpen = false;
      await renderWithKeyBits(bits, true);
    });
  };

  const reveal = (title, node) => {
    if (title) document.title = title;
    const app = document.getElementById("app");
    if (app) {
      app.replaceChildren(node);
      app.hidden = false;
    }
    document.body.classList.add("is-ready");
    const loader = document.getElementById("loader");
    if (loader) loader.remove();
  };

  const renderWithKeyBits = async (bits, hasCookie) => {
    const aes = await importAes(bits);
    const data = await cleanUnlock(rawPayload, aes);
    const rendered = data.page === "archive" ? renderArchive(data) : renderBrief(data);
    reveal(rendered.title, rendered.node);
    paintGate(hasCookie);
  };

  const renderWithRaw = async (bitsOrEmpty, deriveEmpty) => {
    if (deriveEmpty) {
      const bits = await deriveBits("", kdf);
      await renderWithKeyBits(bits, false);
      paintGate(false);
      return;
    }
    await renderWithKeyBits(bitsOrEmpty, true);
  };

  const start = async () => {
    try {
      kdf = readKdf();
      rawPayload = JSON.parse(document.getElementById("payload")?.textContent || "");
      const stored = readCookie();
      if (stored) {
        try {
          const bits = b64toBytes(stored);
          if (bits.length === 32) {
            gateOpen = false;
            await renderWithKeyBits(bits, true);
            return;
          }
        } catch {
          /* try empty key instead */
        }
      }
      gateOpen = true;
      await renderWithRaw(new Uint8Array(0), true);
    } catch {
      const loader = document.getElementById("loader");
      if (loader) {
        loader.classList.add("loader-fail");
        const text = loader.querySelector(".loader-text");
        if (text) text.textContent = "Could not load.";
      }
    }
  };

  start();
})();

(() => {
  const SITE = "https://alfapigeon.github.io/ghost-briefs";
  const FEED = `${SITE}/feed.xml`;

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

  const b64 = (s) => {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  };

  const decryptEnvelope = async (env) => {
    if (!env || !env.iv || !env.ct) throw new Error("missing envelope");
    if (typeof __loadKey !== "function") throw new Error("missing material");
    const key = await __loadKey();
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64(env.iv) },
      key,
      b64(env.ct)
    );
    return JSON.parse(new TextDecoder().decode(plain));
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

  const outbound = (href, className, text) =>
    el(
      "a",
      {
        class: className || "",
        href,
        rel: "nofollow noreferrer noopener",
        target: "_blank",
      },
      text
    );

  const formatDay = (iso, style) => {
    const [y, m, d] = iso.split("-").map(Number);
    const date = new Date(Date.UTC(y, m - 1, d));
    const opts =
      style === "short"
        ? { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }
        : {
            weekday: style === "long" ? "long" : "short",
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
        const id = (cve.id || "").toUpperCase();
        const a = outbound(`https://nvd.nist.gov/vuln/detail/${id}`, "cve", "");
        a.append(el("span", { class: "cve-id" }, id));
        pills.append(a);
      }
      if (item.severity) {
        const slug = String(item.severity).toLowerCase();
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
        el(
          "p",
          { class: "action" },
          el("span", { class: "action-label" }, "Action:"),
          " ",
          item.action
        )
      );
    }

    if (item.url) {
      const label = `${item.source || item.url} ↗`;
      card.append(outbound(item.url, "card-link", label));
    }
    return card;
  };

  const renderBrief = (data) => {
    const brief = data.brief || data;
    const date = brief.date;
    const title = brief.title || `Ghost Brief — ${date}`;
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
        el("button", { type: "button", class: "btn btn-ghost", id: "toggle-all", "aria-pressed": "true" }, "Collapse all")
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
        bits.push(item.headline || "", item.text || "", item.url || "");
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
          el("h1", {}, "Ghost Daily Brief"),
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
        a.append(el("h2", {}, brief.title || `Ghost Brief — ${brief.date}`));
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
    return { title: data.title || "Ghost Daily Brief", node: frag };
  };

  const fail = (message) => {
    const loader = document.getElementById("loader");
    if (loader) {
      loader.classList.add("loader-fail");
      const text = loader.querySelector(".loader-text");
      if (text) text.textContent = message || "Could not load.";
    }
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

  const start = async () => {
    try {
      const raw = document.getElementById("payload")?.textContent || "";
      const env = JSON.parse(raw);
      const data = await decryptEnvelope(env);
      const kind = data.page || (data.briefs ? "archive" : "brief");
      const rendered = kind === "archive" ? renderArchive(data) : renderBrief(data);
      reveal(rendered.title, rendered.node);
    } catch (err) {
      fail("Could not load.");
    }
  };

  start();
})();

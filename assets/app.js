(() => {
  const feedUrl = "https://alfapigeon.github.io/ghost-briefs/feed.xml";
  const archive = document.querySelector("#archive");
  const empty = document.querySelector("#empty");
  const errorBox = document.querySelector("#error");
  const meta = document.querySelector("#results-meta");
  const search = document.querySelector("#search");
  const chips = [...document.querySelectorAll("[data-filter]")];
  const copyBtn = document.querySelector("#rss-copy");

  const SECTION_LABEL = {
    agents: "Agents",
    aiml: "AI/ML",
    vr: "VR",
    security: "Security",
    other: "Other",
  };

  const formatDate = (iso) => {
    const [y, m, d] = iso.split("-").map(Number);
    const date = new Date(Date.UTC(y, m - 1, d));
    return new Intl.DateTimeFormat("en-GB", {
      weekday: "short",
      day: "numeric",
      month: "short",
      year: "numeric",
      timeZone: "UTC",
    }).format(date);
  };

  const sectionIds = (brief) =>
    [...new Set((brief.sections || []).map((s) => s.id || "other"))];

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

  const selectedFilters = () =>
    chips
      .filter((c) => c.dataset.filter !== "all" && c.getAttribute("aria-pressed") === "true")
      .map((c) => c.dataset.filter);

  const setAllActive = () => {
    for (const chip of chips) {
      chip.setAttribute("aria-pressed", chip.dataset.filter === "all" ? "true" : "false");
    }
  };

  const render = (briefs) => {
    const q = (search?.value || "").trim().toLowerCase();
    const filters = selectedFilters();
    const shown = briefs.filter((brief) => {
      if (q && !haystack(brief).includes(q)) return false;
      if (filters.length) {
        const ids = sectionIds(brief);
        if (!filters.some((id) => ids.includes(id))) return false;
      }
      return true;
    });

    if (meta) {
      const noun = shown.length === 1 ? "brief" : "briefs";
      meta.textContent =
        shown.length === briefs.length
          ? `${shown.length} ${noun}`
          : `${shown.length} of ${briefs.length} ${noun}`;
    }

    if (!archive) return;
    archive.replaceChildren();

    if (!shown.length) {
      if (empty) empty.hidden = false;
      return;
    }
    if (empty) empty.hidden = true;

    for (const brief of shown) {
      const a = document.createElement("a");
      a.className = "brief-teaser";
      a.href = brief.url || `briefs/${brief.date}.html`;

      const date = document.createElement("p");
      date.className = "teaser-date";
      date.textContent = formatDate(brief.date);

      const h2 = document.createElement("h2");
      h2.textContent = brief.title || `Ghost Brief — ${brief.date}`;

      const chipWrap = document.createElement("div");
      chipWrap.className = "teaser-chips";
      for (const section of brief.sections || []) {
        const tag = document.createElement("span");
        const id = section.id || "other";
        tag.className = `tag tag-${id}`;
        const n = (section.items || []).length;
        tag.textContent = `${section.name || SECTION_LABEL[id] || id} ${n}`;
        chipWrap.append(tag);
      }

      a.append(date, h2);
      if (chipWrap.childElementCount) a.append(chipWrap);

      const first = (brief.sections || []).flatMap((s) => s.items || [])[0];
      if (first && (first.headline || first.text)) {
        const lead = document.createElement("p");
        lead.className = "teaser-lead";
        lead.textContent = first.headline || first.text;
        a.append(lead);
      }

      archive.append(a);
    }
  };

  const bind = (briefs) => {
    search?.addEventListener("input", () => render(briefs));
    for (const chip of chips) {
      chip.addEventListener("click", () => {
        if (chip.dataset.filter === "all") {
          setAllActive();
        } else {
          const on = chip.getAttribute("aria-pressed") === "true";
          chip.setAttribute("aria-pressed", on ? "false" : "true");
          const any = selectedFilters().length > 0;
          const allChip = chips.find((c) => c.dataset.filter === "all");
          allChip?.setAttribute("aria-pressed", any ? "false" : "true");
        }
        render(briefs);
      });
    }
    render(briefs);
  };

  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      const original = copyBtn.textContent;
      try {
        await navigator.clipboard.writeText(feedUrl);
        copyBtn.textContent = "Copied feed link";
        copyBtn.classList.add("is-copied");
      } catch {
        window.prompt("Copy the RSS feed link:", feedUrl);
        copyBtn.textContent = "Feed link ready";
      }
      window.setTimeout(() => {
        copyBtn.textContent = original;
        copyBtn.classList.remove("is-copied");
      }, 2000);
    });
  }

  fetch("briefs/index.json")
    .then((res) => {
      if (!res.ok) throw new Error(`Could not load briefs (${res.status})`);
      return res.json();
    })
    .then((data) => {
      const briefs = Array.isArray(data) ? data : data.briefs || [];
      bind(briefs);
    })
    .catch((err) => {
      if (errorBox) {
        errorBox.hidden = false;
        errorBox.textContent = err.message || "Could not load briefs.";
      }
    });
})();

(() => {
  const sections = [...document.querySelectorAll("details.section-toggle")];
  const btn = document.querySelector("#toggle-all");

  const sync = (block) => {
    const summary = block.querySelector("summary");
    if (summary) summary.setAttribute("aria-expanded", block.open ? "true" : "false");
  };

  const refreshControl = () => {
    if (!btn || !sections.length) return;
    const allOpen = sections.every((block) => block.open);
    btn.textContent = allOpen ? "Collapse all" : "Expand all";
    btn.setAttribute("aria-pressed", allOpen ? "true" : "false");
  };

  sections.forEach((block) => {
    sync(block);
    block.addEventListener("toggle", () => {
      sync(block);
      refreshControl();
    });
  });

  if (btn && sections.length) {
    btn.addEventListener("click", () => {
      const allOpen = sections.every((block) => block.open);
      sections.forEach((block) => {
        block.open = !allOpen;
        sync(block);
      });
      refreshControl();
    });
    refreshControl();
  }
})();

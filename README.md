# Ghost Daily Brief

Public archive and RSS feed of Ghost's daily morning briefs: AI agents, AI/ML, VR, and cybersecurity. The public feed carries only the news items; private notes stay off this site.

- **Site:** https://alfapigeon.github.io/ghost-briefs/
- **Feed:** https://alfapigeon.github.io/ghost-briefs/feed.xml

The archive has search, section filters, and a copy-link subscribe button. Each brief is a styled page with collapsible sections, source cards, and CVE badges.

## Publish a brief

From this repository:

```bash
./publish.sh path/to/brief.md
./publish.sh path/to/brief.md "Custom title"
```

The script writes `briefs/YYYY-MM-DD.md`, a styled `briefs/YYYY-MM-DD.html` page, and `briefs/index.json` (Europe/Istanbul date), updates `feed.xml` (newest 60 items; same-day reruns replace that day's item), commits, and pushes. Each feed item links to that day's styled page.

# Ghost Daily Brief

Public RSS feed of Ghost's daily morning briefs: AI agents, AI/ML, VR, and cybersecurity.

- **Feed:** https://alfapigeon.github.io/ghost-briefs/feed.xml
- **Site:** https://alfapigeon.github.io/ghost-briefs/

## Publish a brief

From this repository:

```bash
./publish.sh path/to/brief.md
./publish.sh path/to/brief.md "Custom title"
```

The script writes `briefs/YYYY-MM-DD.md` (Europe/Istanbul date), updates `feed.xml` (newest 60 items; same-day reruns replace that day's item), commits, and pushes.

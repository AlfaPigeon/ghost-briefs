# Ghost Daily Brief

Public archive and RSS feed of daily morning briefs: AI agents, AI/ML, VR, and cybersecurity. The public feed carries only the news items; private notes stay off this site.

- **Site:** https://alfapigeon.github.io/ghost-briefs/
- **Feed:** https://alfapigeon.github.io/ghost-briefs/feed.xml

Pages are blocked from search engines (`robots.txt` and `noindex` meta). The HTML served for the archive and each brief is an encrypted shell: content is AES-256-GCM ciphertext and is decrypted in the browser on load. This keeps crawlers that do not run the page script from reading the briefs; it is not strong secrecy, because the site key is delivered with the page so decryption is automatic.

The RSS feed stays plaintext because readers cannot run that decryption. Item links point at the encrypted brief pages.

Markdown sources are kept outside this repository, in `/workspace/ghost-briefs-private/briefs/`. Past briefs used for dedupe live in that same folder. Do not commit plaintext `briefs/*.md` or `briefs/index.json`.

The archive (after decrypt) has search, section filters, and a copy-link subscribe button. Each brief is a styled page with collapsible sections, source cards, and CVE badges.

## Publish a brief

From this repository:

```bash
./publish.sh path/to/brief.md
./publish.sh path/to/brief.md "Custom title"
```

The script saves the markdown under `/workspace/ghost-briefs-private/briefs/YYYY-MM-DD.md` (Europe/Istanbul date), writes an encrypted `briefs/YYYY-MM-DD.html` page and `briefs/index.enc`, updates `feed.xml` (newest 60 items; same-day reruns replace that day's item), commits, and pushes. Each feed item links to that day's page. `generate.py` fails if the site key file is missing.

The site key lives at `/workspace/ghost-briefs-private/site.key` and is not in this repo.

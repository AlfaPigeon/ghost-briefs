# Ghost Daily Brief

Public archive and RSS feed of daily morning briefs: AI agents, AI/ML, VR, and cybersecurity. Private notes stay off this site.

- **Site:** https://alfapigeon.github.io/ghost-briefs/
- **Feed:** https://alfapigeon.github.io/ghost-briefs/feed.xml

Pages are blocked from search engines (`robots.txt` and `noindex` meta). Every text field on the archive, each brief page, and the RSS feed is encrypted at rest (AES-256-CTR). The pages stay scrambled until you enter a key in the box on the site; the derived key is stored in a cookie so you can come back without typing it again, and you can change or forget it at any time. A wrong key still unlocks a page of the same layout, but the text will not make sense. There is no check that tells you whether a key is correct, and the key is not stored in this repository.

Because RSS readers cannot run the decrypt step, the feed itself shows ciphertext. Item links still point at that day's brief page.

Markdown sources are kept outside this repository, in `/workspace/ghost-briefs-private/briefs/`. Past briefs used for dedupe live in that same folder. Do not commit plaintext `briefs/*.md` or `briefs/index.json`.

The archive (after a correct key) has search, section filters, and a copy-link subscribe button. Each brief is a styled page with collapsible sections, source cards, and CVE badges.

## Publish a brief

From this repository:

```bash
./publish.sh path/to/brief.md
./publish.sh path/to/brief.md "Custom title"
```

The script saves the markdown under `/workspace/ghost-briefs-private/briefs/YYYY-MM-DD.md` (Europe/Istanbul date), writes an encrypted `briefs/YYYY-MM-DD.html` page and `briefs/index.enc`, updates `feed.xml` (newest 60 items; same-day reruns replace that day's item), commits, and pushes. `generate.py` fails if the passphrase file is missing. The passphrase file lives outside this repo and must never be committed.

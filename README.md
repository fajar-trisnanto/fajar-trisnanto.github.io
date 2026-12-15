# Fajar Wijitrisnanto — Personal Website

Static personal website with an automated **AI Security Vulnerability & Trend Watch** feed powered by Python + GitHub Actions.

## Quick Setup: GitHub Pages (Launch Today)
1. Create a new repository on GitHub (for a user site URL like `https://<username>.github.io`, name the repo `<username>.github.io`; or any repo name like `website` for `https://<username>.github.io/website`).
2. Copy the contents of this folder into the repository root (`index.html`, `styles.css`, `ai_security_feed.json`, `_headers`, `scripts/`, `.github/`).
3. Push to the `main` branch.
4. On GitHub, go to **Settings → Pages → Source: Deploy from a branch → Branch: `main` / `/ (root)` → Save**.
5. Go to **Actions → Update AI Security Feed → Run workflow** to trigger your first live pull from CISA KEV, GitHub Advisories, and NIST NVD (after that, it runs automatically every 12 hours).

## Weekend Upgrade: Cloudflare Pages + Custom Domain
- In Cloudflare Dashboard → **Workers & Pages → Create → Pages → Connect to Git**, select the same GitHub repository.
- Leave Build command empty and Build output directory as `/`.
- Cloudflare automatically serves [`_headers`](_headers) for security headers and rebuilds within seconds whenever GitHub Actions updates `ai_security_feed.json`.

## Local Feed Script Test
```bash
# Run offline parser/ranking self-test
python3 scripts/update_ai_feed.py --self-test

# Fetch live feeds without modifying ai_security_feed.json
python3 scripts/update_ai_feed.py --dry-run
```

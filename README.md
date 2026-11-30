# PhishGuard Inspector — Gmail Phishing Detection Add-on

A Google Apps Script (V8) Gmail Add-on that detects phishing and social engineering attacks using:
1. **Zero-latency local heuristics** (`Heuristics.gs`) — runs automatically when you open an email, with no API keys required.
2. **VirusTotal v3 URL scanning** (`Tools.gs`) — on-demand reputation check for up to 3 extracted URLs.
3. **Gemini AI SOC triage** (`Tools.gs`) — on-demand psychological manipulation & social engineering analysis using `gemini-3.8-flash`.

## Multi-User / Zero-Quota-Sharing Architecture (BYOK)

To ensure public users **never** consume the publisher's API quota:
- **Per-user storage (`UserProperties`)**: Each user saves their own optional `VIRUSTOTAL_API_KEY` and `GEMINI_API_KEY` directly inside Gmail via **API Keys Settings (BYOK)**.
- **Per-user caching (`CacheService`)**: VirusTotal URL results are cached for 6 hours and Gemini message verdicts for 1 hour per user, minimizing duplicate API calls and protecting against HTTP `429` rate limits.
- **No external backend**: Everything runs inside Google Apps Script; no developer server ever sees user emails or API keys.

## Project Files

- `appsscript.json` — Google Workspace Add-on manifest (minimal OAuth scopes + `universalActions` + `urlFetchWhitelist`).
- `Code.gs` — Gmail contextual trigger (`onGmailMessageOpen`), `CardService` UI, and BYOK Settings card.
- `Heuristics.gs` — Local rule engine (Reply-To spoofing, brand impersonation on free webmail, `http://` / IP / shortener / anchor-mismatch links, and English + Arabic urgency triggers).
- `Tools.gs` — VirusTotal v3 & Gemini API integrations using `UserProperties` and `CacheService`.
- `PRIVACY_POLICY.md` — Privacy policy template for Google Workspace Marketplace / OAuth verification.

## Quick Self-Install (For Individual Users / GitHub)

1. Open [script.google.com](https://script.google.com) and create a **New project**.
2. Go to **Project Settings** and enable **Show "appsscript.json" manifest file in editor**.
3. Copy `appsscript.json`, `Code.gs`, `Heuristics.gs`, and `Tools.gs` into the project and save.
4. Click **Deploy → Test deployments → Install** for **Gmail**.
5. Open Gmail, open any email, click the **PhishGuard Inspector** icon in the right sidebar, and authorize the add-on.
6. *(Optional)* Click **API Keys Settings (BYOK)** inside the card (or in the `⋮` menu) to save your own free VirusTotal and Gemini API keys.

## Publishing to Google Workspace Marketplace (For Public Store Listing)

1. Create a standard **Google Cloud Platform (GCP)** project and link its Project Number in Apps Script **Project Settings**.
2. Host `PRIVACY_POLICY.md` on a public HTTPS URL (e.g., GitHub Pages or your own domain).
3. In Google Cloud Console, configure the **OAuth Consent Screen** (External) with the 3 scopes from `appsscript.json`:
   - `https://www.googleapis.com/auth/gmail.addons.execute`
   - `https://www.googleapis.com/auth/gmail.addons.current.message.readonly`
   - `https://www.googleapis.com/auth/script.external_request`
4. In Apps Script, click **Deploy → New deployment → Add-on** to create a versioned deployment.
5. Enable **Google Workspace Marketplace SDK** in GCP Console, fill in the Store Listing (app icon, banner, screenshots, Privacy Policy URL, and Apps Script Deployment ID), and submit for Google OAuth & Marketplace review.

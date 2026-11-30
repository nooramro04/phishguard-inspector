# Privacy Policy — PhishGuard Inspector

**Last Updated:** 2026-11-30

PhishGuard Inspector is a Gmail Add-on built on Google Apps Script. We are committed to minimizing data access and keeping all email data under your control.

## 1. Data Accessed
When you open a message in Gmail and invoke the add-on, PhishGuard Inspector reads only the currently open email (`gmail.addons.current.message.readonly`), specifically:
- `From`, `Reply-To`, and `Subject` headers
- Plain-text and HTML message bodies (for local heuristic inspection and link extraction)

## 2. How Data Is Processed
- **Local Heuristic Analysis (Default):** Runs entirely within Google Apps Script's runtime on Google's infrastructure. No email content leaves Google Apps Script during local heuristic inspection.
- **Optional External Scans (User-Initiated Only):**
  - **Deep Scan URLs (VirusTotal):** Only executed when you explicitly click the scan button. Sends up to 3 extracted HTTP/HTTPS URLs to VirusTotal (`https://www.virustotal.com/api/v3/`) using **your own** VirusTotal API key.
  - **AI Threat Analysis (Gemini):** Only executed when you explicitly click the analysis button. Sends the open email's metadata, extracted URLs, and truncated body to the Gemini API (`https://generativelanguage.googleapis.com/`) using **your own** Gemini API key.

## 3. Data Storage & Retention
- **No Developer Servers:** The add-on developer operates no external servers and does not collect, log, sell, or store your emails, URLs, or API keys.
- **API Keys:** Your optional VirusTotal and Gemini API keys are stored privately in your own Google account via Apps Script `UserProperties` and can be removed at any time via **Clear Saved Keys**.
- **Temporary Cache:** Scan results may be temporarily cached for up to 1–6 hours in your private Google Apps Script `UserCache` to reduce duplicate API calls.

## 4. Google API Services User Data Policy
PhishGuard Inspector's use of information received from Google APIs adheres to the [Google API Services User Data Policy](https://developers.google.com/terms/api-services-user-data-policy), including the Limited Use requirements.

## 5. Contact
For questions or support, please open an issue in the project repository or contact the project maintainer.

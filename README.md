# Phishing Email Detection Platform

A cybersecurity class project that estimates the phishing risk of a fictional email. You paste in the sender, subject, and body, optionally add a URL and attachments, and the page returns a 0–100 risk score with a Low, Medium, or High classification. Every point is explained: the results list each indicator that was found, which link or file it came from, and what to do next. All analysis runs in your browser with plain JavaScript; nothing is sent to a server.

**Status: Implemented.** The web page, detection engine, and automated tests are complete.

## How to run

The page must be served over HTTP. From the project folder:

```
python3 -m http.server 8000 --bind 127.0.0.1
```

Then open <http://localhost:8000> in your browser.

Opening `index.html` directly from disk (a `file://` address) won't work. The scripts are ES modules, which browsers refuse to load from `file://`, and the page's Content Security Policy only allows scripts and styles from the same origin as the page. No build step, npm packages, or API keys are needed.

## How to test

Requires Node.js 20 or newer, which provides the global Web Crypto API used for SHA-256 hashing.

```
npm test
```

This runs every file in `tests/` with Node's built-in test runner (`node --test`). GitHub Actions runs the same command on Node 22 for every pull request and every push to `main`.

## How to use

1. **Sender email address** (required): `name@domain` or `Name <name@domain>`.
2. **Subject** (optional).
3. **Message body** (required): plain text or pasted HTML, up to 100,000 characters. Links found in the body are listed below the field as you type.
4. **Additional URL** (optional): a link to check on its own. It is never visited.
5. **Attachments** (optional): up to 10 files. Files over 5 MB are listed but not read.
6. Select **Analyze Email**. Invalid input is reported next to the field, and analysis doesn't run until it is fixed.
7. Select **Clear** to empty the form and the results.

The results panel shows:

- **Score and classification**, with a short assessment.
- **Recommendations** based on the classification and the categories that were triggered.
- **Score breakdown**: each triggered category and its points, and the total.
- **Findings**, grouped by category. Each finding quotes the phrase, names the link, or names the file that caused it.
- **Links**: one card per link with its hostname, domain, scheme, displayed text, where it was found, and a plain-language explanation of every issue.
- **Attachments**: one card per file with its extension, size, detected type, signature check, SHA-256 hash, and explanations.
- **Warnings** for anything that could not be checked, such as a file over the size limit.

## File structure

| Path | Purpose |
| --- | --- |
| `index.html` | Page structure, form, results panel, and Content Security Policy. |
| `style.css` | Responsive layout (two columns on wide screens, one on narrow screens), dark mode, and reduced motion. |
| `app.js` | Page logic: input validation, reading files as bytes, calling the analyzer, and rendering results with `textContent`. |
| `analyzer.js` | Scoring core: categories, points, classification, and `analyzeEmail` / `analyzeEmailAsync`. DOM-free. |
| `recommendations.js` | Builds the recommendations list from a result. DOM-free. |
| `rules/content.js` | Urgency, threat, credential, and payment phrase rules, plus sender impersonation and lookalike-domain checks. |
| `rules/links.js` | Link extraction (plain text, HTML anchors, URL field), parsing, and link checks. |
| `rules/attachments.js` | Attachment inspection (extension, size, file signature, SHA-256) and the dangerous-attachment rule. |
| `tests/` | Automated tests for every rule, the scoring, the recommendations, and static safety checks on the page code. |
| `.github/workflows/test.yml` | GitHub Actions workflow that runs `npm test`. |

## Checks

**Content** (subject and body; case-insensitive, whole words only):

- **Urgency**: e.g. "act now", "urgent", "within 24 hours", "final notice".
- **Threats and pressure**: e.g. "will be suspended", "legal action", "unauthorized activity".
- **Credential requests**: e.g. "password", "verify your account", "SSN", "PIN".
- **Unusual payment requests**: e.g. "wire transfer", "gift card", "bitcoin", "overdue invoice". Findings note possible business email compromise (BEC).
- **Sender impersonation**: a known organization (for example PayPal, Microsoft, the IRS, ULM, or the fictional Example Bank) is named in the display name, subject, or body, but the sender's domain is not that organization's domain or a subdomain of it.

**Sender domain**:

- **Lookalike domains**: a sender domain one character away from a known organization's domain, such as `paypa1.com`, is flagged as possible typosquatting.

**Links** (from plain text, pasted HTML anchors, and the URL field):

- Host is an IP address.
- `@` before the host, which hides the real destination.
- Misleading hostname: an organization's name appears in the hostname, but the host isn't on its domain (e.g. `paypal.com.secure-login.example`).
- Punycode (`xn--`) hostnames.
- Excessive complexity: over 100 characters, more than 4 hostname labels, 5 or more percent-encoded characters, or a non-standard port.
- `javascript:` or `data:` links.
- Misleading link text: the visible text shows one domain, but the link goes to another.
- Every link also gets a scheme note. HTTPS is encrypted but doesn't prove a site is trustworthy, and HTTP is not encrypted.

**Attachments**:

- Dangerous extensions that can run code (e.g. `.exe`, `.scr`, `.js`, `.vbs`, `.ps1`, `.msi`, `.lnk`, `.iso`).
- Macro-enabled Office files (`.docm`, `.xlsm`, `.pptm`).
- Double extensions that disguise the real type, such as `report.pdf.exe`.
- File signature (magic bytes) that doesn't match the extension, for PDF, PNG, JPEG, GIF, ZIP-based Office files, older Office files, and Windows executables. A matching signature is reported, but it does not mean the file is safe.
- SHA-256 hash of every inspected file.

## Risk scoring

Each triggered category adds its points once per email, no matter how many findings it has. The total is capped at 100.

| Category | Points |
| --- | ---: |
| Urgent or threatening language | 15 |
| Request for sensitive information | 20 |
| Sender identity mismatch | 20 |
| Unusual payment request | 15 |
| Suspicious URL characteristics | 15 |
| Misleading link destination | 15 |
| Potentially dangerous attachment | 15 |

| Score | Classification |
| --- | --- |
| 0–29 | Low |
| 30–59 | Medium |
| 60–100 | High |

A low score means no strong indicators were found. It does not confirm that an email is legitimate.

## Safety

- **Browser only.** All analysis runs locally in the page. There is no backend, and the Content Security Policy blocks network requests (`connect-src 'none'`) and form submission.
- **Links are never opened.** Links are parsed as text and shown as plain text. The page never fetches, visits, or previews them, and creates no clickable links for them.
- **Files are never executed.** Attachments are read as bytes only, to check the signature and compute the hash. They are never opened, rendered, or run. Files over 5 MB are not read at all.
- **No HTML injection.** Email content is only inserted with `textContent`, never `innerHTML`. `tests/ui-safety.test.js` fails the build if the page code uses `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, or web storage.
- Use fictional emails and harmless sample files only.

## Test plan

Use fictional messages and harmless sample files.

| # | Sample | Expected findings | Expected score | Actual (browser) | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 1 | Routine university announcement | No indicators detected | 0 · Low | 0 · Low | [sample1-routine.png](docs/screenshots/sample1-routine.png) |
| 2 | Urgent password verification | Urgency and credential request | 35 · Medium | 35 · Medium | [sample2-password.png](docs/screenshots/sample2-password.png) |
| 3 | Fictional bank impersonation with an IP-address link | Sender mismatch and suspicious URL | 35 · Medium | 35 · Medium | [sample3-bank-impersonation.png](docs/screenshots/sample3-bank-impersonation.png) |
| 4 | Message with a harmless test file named `report.pdf.exe` | Potentially dangerous attachment | 15 · Low | 15 · Low | [sample4-report-exe.png](docs/screenshots/sample4-report-exe.png) |
| 5 | Routine message with a sample PDF | PDF signature matches and no indicators are detected | 0 · Low | 0 · Low | [sample5-pdf.png](docs/screenshots/sample5-pdf.png) |
| 6 | Urgent HTML message with different displayed and destination domains | Urgency and misleading link destination | 30 · Medium | 30 · Medium | [sample6-misleading-link.png](docs/screenshots/sample6-misleading-link.png) |
| 7 | Demo: urgent password request, IP-address URL, and harmless `report.pdf.exe` | Urgency, credential request, suspicious URL, and potentially dangerous attachment | 65 · High | 65 · High | [sample7-demo.png](docs/screenshots/sample7-demo.png) |

Samples are in samples/samples.json; run npm run samples to reproduce the table.

## Limitations

- **No sender authentication.** The page makes no DNS lookups, so it can't check SPF, DKIM, or DMARC. A spoofed sender that uses the real domain is not detected.
- **Keyword lists can miss or over-match.** The content rules match listed phrases. Phishing worded to avoid them isn't flagged, and harmless text that uses a listed word (for example "PIN") can be.
- **Simplified domain logic.** Domains are compared using a short list of country second-level parts (such as `co.uk`) rather than the full public suffix list. Organization names only match whole hostname parts (between dots or hyphens), and the lookalike check skips names shorter than 5 characters.
- **Limited file checks.** File signatures are only compared for the listed types. A matching signature or HTTPS describes a property of the file or link, not its safety. A single dangerous attachment adds 15 points, which is still a Low score on its own.

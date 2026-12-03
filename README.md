# MailSentinel

![CI](https://github.com/FMBeca/mailsentinel/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**MailSentinel** is a command-line tool, with no required dependencies, that triages a suspicious
email saved as `.eml`. It reads the headers and body, checks what the receiving server said about
the sender's authentication, looks for signs of impersonation, and returns a scored verdict with
the reasons behind it, each mapped to **MITRE ATT&CK**.

## What it does, in plain terms

When someone reports a suspicious email, an analyst has to answer a few questions quickly: did
it really come from who it claims to be, where would a reply or a click go, and what should be
blocked. The answers are in the message itself, mostly in headers that email clients hide.
MailSentinel reads them and points out what does not add up, for example:

- the receiving server checked the sender's domain (SPF, DKIM, DMARC) and it failed;
- the name shown says "PayPal", or shows a company address, but the real address is somewhere else;
- the sender's domain is one character away from a known brand or from the recipient's own company;
- replies would go to a different organisation than the one in the From line;
- a link shows one address but leads to another, or points to a bare IP address;
- the email contains a form that asks for a password, or the text asks you to send one before a
  deadline ("within 24 hours, or your account will be suspended");
- a "supplier" announces new bank details for the next payment;
- an attachment would run code when opened, or hides what it is (`invoice.pdf.exe`).

Each finding adds points to a risk score. The output is a verdict (clean, suspicious, likely
phishing), the evidence for it, and the indicators (domains, IPs) in a defanged form that can be
pasted into a ticket or chat without turning into clickable links.

Passing SPF, DKIM and DMARC only proves that the message really comes from the domain in the From
line, not that the domain is trustworthy: attackers register their own domains and authenticate
them. The sample `phish-credential-form.eml` passes all three checks and is still flagged, by its
content.

## Detections

| Detection | Rule | Severity | MITRE ATT&CK | Status |
|---|---|---|---|---|
| SPF fail / soft fail | MAIL-AUTH-001 | High / Low | [T1566](https://attack.mitre.org/techniques/T1566/) | Done |
| DKIM signature failed | MAIL-AUTH-002 | Medium | [T1566](https://attack.mitre.org/techniques/T1566/) | Done |
| DMARC failed (From domain not authenticated) | MAIL-AUTH-003 | High | [T1566](https://attack.mitre.org/techniques/T1566/) | Done |
| DMARC result for another domain than the From line (edited message, forged header) | MAIL-AUTH-004 | High | [T1566](https://attack.mitre.org/techniques/T1566/) | Done |
| Reply-To points to another organisation | MAIL-SND-001 | Medium | [T1566](https://attack.mitre.org/techniques/T1566/) | Done |
| Return-Path from another organisation, without DMARC pass | MAIL-SND-002 | Low | [T1566](https://attack.mitre.org/techniques/T1566/) | Done |
| Display name shows a different address or domain | MAIL-SND-003 | High | [T1656](https://attack.mitre.org/techniques/T1656/) | Done |
| Display name claims a brand the sender does not own | MAIL-SND-004 | Medium | [T1656](https://attack.mitre.org/techniques/T1656/) | Done |
| Link text shows a different address than the real destination | MAIL-URL-001 | High (Low if DMARC passed) | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Done |
| Link to a bare IP address (including IPv4 written as one number) | MAIL-URL-002 | High | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Done |
| Real host hidden behind an "@" (`https://bank.example@203.0.113.80/`) | MAIL-URL-003 | High | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Done |
| URL shortener hides the destination | MAIL-URL-004 | Low | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Done |
| HTML form inside the email (High with a password field) | MAIL-URL-005 | High / Medium | [T1598](https://attack.mitre.org/techniques/T1598/) | Done |
| Sender domain imitates a brand or the recipient's own domain | MAIL-LOOK-001 | High | [T1656](https://attack.mitre.org/techniques/T1656/) | Done |
| Link domain imitates a brand or the recipient's own domain | MAIL-LOOK-002 | High | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Done |
| Brand name inside an unrelated domain (combosquatting) | MAIL-LOOK-003 | Medium | [T1656](https://attack.mitre.org/techniques/T1656/) | Done |
| Domain mixes alphabets (e.g. Latin and Cyrillic) | MAIL-LOOK-004 | High | [T1656](https://attack.mitre.org/techniques/T1656/) | Done |
| Executable or script attachment (.exe, .js, .lnk, .hta, .ps1, .one...) | MAIL-ATT-001 | High | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Done |
| Disk image attachment (.iso, .img, .vhd), by extension or content | MAIL-ATT-002 | High | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Done |
| Office document with macros (macro extension, or VBA project found inside) | MAIL-ATT-003 | High | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Done |
| HTML or SVG attachment (local phishing page, HTML smuggling) | MAIL-ATT-004 | Medium | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Done |
| Disguised file name: double extension, right-to-left override, padding | MAIL-ATT-005 | High | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Done |
| Executable content behind another extension (`invoice.pdf` that starts with `MZ`) | MAIL-ATT-006 | High | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Done |
| Archive with a dangerous file inside / password-protected archive | MAIL-ATT-007 | High / Medium | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Done |
| Text asks for a password, code, card or personal data (High with a deadline or threat) | MAIL-BODY-001 | Medium / High | [T1598](https://attack.mitre.org/techniques/T1598/) | Done |
| Text asks to pay into new or changed bank details (BEC) | MAIL-BODY-002 | High | [T1657](https://attack.mitre.org/techniques/T1657/) | Done |

T1566 is Phishing (T1566.002: with a link, T1566.001: with an attachment); T1598 is Phishing for
Information (collecting credentials or data rather than delivering malware); T1656 is
Impersonation (pretending to be a trusted person or organisation); T1657 is Financial Theft.

The text rules read the subject and both bodies in English and Portuguese, accents optional.
A sentence counts only when it asks for the data ("reply with your password", "confirme o seu
código"): mentioning a password is not enough, sentences that say the opposite ("we will never
ask for your password") are skipped, and for one-time codes only handing the code to someone
counts, since legitimate mail tells you to enter a code it has just sent. On its own a request
scores below the "suspicious" threshold; with a deadline or a threat it becomes a strong signal.
The phrases are data in `phrases.py`, like the brands in `brands.py`.

URLs are collected from the plain-text body, from HTML link targets (keeping the text each link is
shown with), from URLs written as visible HTML text, and from form actions. Each rule produces at
most one finding per message, so twenty identical links do not count twenty times.

Look-alike domains are found by comparing the sender and link domains with the brands in
`brands.py` and with the recipients' own domains (To and Cc), since supplier fraud often comes from
a domain one letter away from the victim's company. A domain counts as a look-alike when, after
folding characters that look the same (`0`/`o`, `1`/`l`, `rn`/`m`, Cyrillic `а`/Latin `a`), it
matches a reference, or when it is one or two edits away from a reference name of six letters or
more. Punycode (`xn--`) is decoded first, and the evidence shows which characters are not plain
ASCII (`p<U+0430>ypal.example`).

Attachments are listed with their SHA-256 hash, size and declared type, ready to search in a
sandbox or threat intelligence platform. They are never opened or run: the real type is read from
the first bytes, ZIP archives are only listed (nothing is decompressed), and Office files are only
searched for the name of a VBA project. File names are printed with invisible control characters
made visible, so a right-to-left override cannot reverse the name on the analyst's own screen.

## Installation

```bash
git clone https://github.com/FMBeca/mailsentinel.git
cd mailsentinel
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
```

## Usage

```bash
mailsentinel samples/phish-brand-spoof.eml           # table in the terminal
mailsentinel samples/phish-brand-spoof.eml --json    # JSON for scripts
mailsentinel message.eml --no-defang                 # show indicators as they are
mailsentinel message.eml --redact                    # hide who received it, to share the output
mailsentinel message.eml --redact-also Maria         # ...also a name found only in the subject
mailsentinel message.eml --html report.html          # plus a self-contained HTML report
cat message.eml | mailsentinel -                     # read from stdin
```

Analysis of the synthetic sample [`samples/phish-brand-spoof.eml`](samples/phish-brand-spoof.eml):
a "PayPal" message that fails DMARC, diverts replies to another domain and hides a link to a bare
IP behind a legitimate-looking address:

<p align="center">
  <img src="docs/demo.png" width="720"
       alt="mailsentinel output: verdict LIKELY PHISHING with score 100/100; HIGH findings for DMARC failure, link text that differs from the destination and a link to a bare IP; MEDIUM findings for Reply-To to another organisation and a brand in the display name; LOW findings for SPF soft fail and Return-Path mismatch; defanged IOCs">
</p>

### Sharing the output

Reported phishing usually ends up in a ticket or a chat. The verdict does not need to say who
received the message, but the output can: unsubscribe links often carry the recipient's address
(`?email=maria%40example.org`), subjects often start with their name, and Gmail names a downloaded
message after its subject. `--redact` replaces with `[redacted]` every address the message was
delivered to (To, Cc, Delivered-To, X-Original-To) in its plain, defanged and URL-encoded forms,
the distinctive part before the `@`, and the words of the recipients' display names, everywhere
in the output, file name included. A name that only appears in the subject cannot be known from
the headers: add it with `--redact-also NAME`. The sender's address is never redacted.

### HTML report

`--html report.html` also writes the analysis as one offline page to attach to a ticket: verdict
and score, the message headers, SPF / DKIM / DMARC results, the ATT&CK techniques found, every
finding with its evidence, and the indicators, attachments with their SHA-256 included. It follows
the same `--no-defang` and `--redact` options as the other outputs.

The page is built from text the attacker wrote, so it is treated as hostile: every value is
escaped, invisible and right-to-left control characters are shown as tags (`<U+202E>`),
indicators are plain text and never links, and a strict Content-Security-Policy blocks scripts,
remote resources and forms. The only links are to the MITRE ATT&CK pages of each technique.
Light and dark themes follow the system setting, and the page prints cleanly.

<p align="center">
  <img src="docs/report-html.png" width="720"
       alt="MailSentinel HTML report in dark theme: Likely phishing banner with score 100/100, message headers, SPF softfail, DKIM none and DMARC fail, ATT&CK technique chips, and the first findings with their evidence">
</p>

To get an `.eml` file: in Outlook on the web or Thunderbird, use "Save as" / "Download"; in Gmail,
"Show original" then "Download original". Outlook desktop `.msg` files are not supported yet.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean |
| 1 | Suspicious or likely phishing (`--fail-on phishing` to exit 1 only for the latter) |
| 2 | The file cannot be read or is not an email, or the HTML report cannot be written |

### Scoring

Each finding adds its points; the score is capped at 100. A score of 20 or more is *suspicious*
(one strong signal, such as a DMARC failure), 50 or more is *likely phishing* (several signals
pointing the same way). The verdict supports a decision; it does not replace the analyst.

## How it works

- **Parsing** uses Python's `email` package. Address headers are read from the raw text, because
  the structured parser silently drops the address from a malformed header, and malformed headers
  are common in phishing.
- **Authentication results are read, not recomputed.** MailSentinel trusts only the topmost
  `Authentication-Results` header, the one added by the server that received the message. Headers
  further down were added earlier in the path, and a sender can write a fake `spf=pass` there.
  The DMARC result must also be for the domain in the From line: the receiving server records
  that domain as `header.from`, so a result for another domain means the message was edited after
  it arrived, or the header was not written by the receiving server. Such a "pass" vouches for
  nothing and is reported (MAIL-AUTH-004).
- **Domains are compared by organisation** (`news.example.com` and `example.com` match), using a
  short built-in list of multi-label suffixes such as `co.uk` and `com.pt` instead of the full
  Public Suffix List.
- **No network access.** Nothing is looked up or sent anywhere; the analysis works offline on the
  file alone.
- **Missing evidence is not evidence.** A message without authentication headers gets no finding
  for it, and a file that does not look like an email is an error (exit code 2), never "clean".

## Roadmap

v0.1.0:

- [x] Parser for headers and text/HTML bodies; Received chain
- [x] SPF / DKIM / DMARC results and sender consistency rules
- [x] Scored verdict, table and JSON output, exit codes, defanged indicators
- [x] URLs and domains from text and HTML, including links whose text differs from the destination
- [x] Attachments with SHA-256 and dangerous or double extensions
- [x] Lookalike sender and link domains

v0.2.0:

- [x] Requests for credentials or other information in the text (T1598), new bank details (T1657)
- [x] Check that the DMARC result refers to the domain in the From line (detects edited `.eml` files)
- [x] Option to hide the recipient's identity in the output (`--redact`, `--redact-also`)

v0.3.0:

- [x] Self-contained HTML report (`--html`)

Next:

- [ ] Outlook `.msg` files, optional reputation lookups

## Samples and testing

All messages in `samples/` and in the tests are synthetic, written for this project, and use only
documentation domains (`example.com`, `.net`, `.org`, the reserved `.example` TLD) and IP ranges
(RFC 5737, RFC 3849). The
attachment samples are generated by `scripts/make_attachment_samples.py` and contain harmless
placeholders (a JavaScript comment, a few bytes named `.lnk`), not malware. Every
detection rule has tests for the malicious case and for legitimate mail that must not trigger it.

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
```

Do not commit real emails: they contain other people's personal data. The `private/` folder is
ignored by git for local testing.

## License

MIT

"""Self-contained HTML report: one file, no JavaScript, no external resources.

A reported phishing email is written by the attacker: subject, names, link text, file names.
A report that pasted that text into HTML as-is would run the attacker's payload in the analyst's
browser (stored XSS through the email). So:

- every value goes through html.escape();
- invisible and bidirectional control characters are shown as tags (<U+202E>), so a
  right-to-left override cannot reverse text on the page;
- indicators are shown as text, never as links (defanged by default);
- a strict Content-Security-Policy forbids scripts, remote loads and forms as a second layer.

The page is built from Analysis.to_dict(), so --no-defang and --redact apply to it exactly as
to the JSON output.
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone
from html import escape

from mailsentinel import __version__
from mailsentinel.analysis import PHISHING_AT, SUSPICIOUS_AT
from mailsentinel.files import display_name

# No scripts, no remote resources, no forms: only the inline stylesheet may load.
_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
_TECHNIQUE = re.compile(r"T(\d{4})(?:\.(\d{3}))?")
_LABELS = {"clean": "Clean", "suspicious": "Suspicious", "phishing": "Likely phishing"}
# Finding detail keys as an analyst would write them.
_KEY_LABELS = {
    "spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC", "dmarc_checked": "DMARC checked for", "urls": "URLs",
    "reply_to": "Reply-To", "return_path": "Return-Path", "form_action": "Form action", "sha256": "SHA-256",
}
_AUTH_STATE = {"pass": "ok", "fail": "bad", "permerror": "bad", "softfail": "warn", "temperror": "warn"}


def _e(value: object) -> str:
    return escape(display_name(str(value)), quote=True)


def _code(value: object) -> str:
    return f"<code>{_e(value)}</code>" if str(value) else '<span class="muted">none</span>'


def _mitre_link(tech: str) -> str:
    m = _TECHNIQUE.fullmatch(tech)
    if not m:
        return _e(tech)
    url = f"https://attack.mitre.org/techniques/T{m.group(1)}/" + (f"{m.group(2)}/" if m.group(2) else "")
    return f'<a href="{_e(url)}" rel="noopener noreferrer">{_e(tech)}</a>'


def _rows(pairs: list[tuple[str, str]]) -> str:
    return "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in pairs)


def _finding(f: dict) -> str:
    sev = f["severity"]
    details = [(_e(_KEY_LABELS.get(k, k.replace("_", " ").capitalize())), _code(v))
               for k, v in f["details"].items() if v]
    return (
        f'<article class="finding sev-{_e(sev)}">'
        f'<header><span class="badge {_e(sev)}">{_e(sev.upper())}</span>'
        f'<h3>{_e(f["title"])}</h3><code class="rule">{_e(f["rule_id"])}</code></header>'
        f'<dl>{_rows([("Points", "+" + _e(f["score"])), ("MITRE ATT&amp;CK", _mitre_link(f["mitre_technique"]))])}'
        f"{_rows(details)}</dl></article>"
    )


def _table(head: list[str], rows: list[list[str]]) -> str:
    th = "".join(f"<th>{h}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="scroll"><table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def _indicators(iocs: dict) -> str:
    parts = []
    simple = [("Sender domains", iocs["sender_domains"]), ("Received IPs (oldest hop first)", iocs["received_ips"]),
              ("URL domains", iocs["url_domains"])]
    rows = [(name, ", ".join(_code(v) for v in values)) for name, values in simple if values]
    if rows:
        parts.append(f'<dl class="grid">{_rows(rows)}</dl>')
    if iocs["urls"]:
        urls = [[_code(u["url"]), _e(u["text"]) if u["text"] and u["text"] != u["url"] else "",
                 _e(u["source"])] for u in iocs["urls"]]
        parts.append(f"<h3>URLs ({len(urls)})</h3>" + _table(["URL", "Shown as", "Found in"], urls))
    if iocs["attachments"]:
        rows = []
        for a in iocs["attachments"]:
            flags = [x for x in (a["type_mismatch"] and f"real type: {a['real_type']}", a["encrypted"] and "encrypted",
                                 a["macros"] and "macros", a["inline"] and "inline") if x]
            contents = "".join(f"<li>{_code(n)}</li>" for n in a["archive_contents"])
            rows.append([
                _code(a["filename"] or "(no name)") + (f"<ul>{contents}</ul>" if contents else ""),
                _e(a["content_type"]), _e(a["size"]), f'<code class="hash">{_e(a["sha256"])}</code>',
                _e(", ".join(flags)),
            ])
        parts.append(f"<h3>Attachments ({len(rows)})</h3>"
                     + _table(["File", "Type", "Bytes", "SHA-256", "Notes"], rows))
    return "".join(parts) or '<p class="muted">No indicators.</p>'


def render_html(data: dict, *, source: str, generated: datetime | None = None) -> str:
    """Build the report from Analysis.to_dict() output. ``source`` is the analysed file as shown."""
    generated = generated or datetime.now(timezone.utc)
    verdict, score = data["verdict"], int(data["score"])
    h, a = data["headers"], data["authentication"]
    findings = data["findings"]

    techniques = Counter(f["mitre_technique"] for f in findings)
    mitre = ""
    if techniques:
        chips = "".join(f"<li>{_mitre_link(t)} <small>&times;{n}</small></li>" for t, n in sorted(techniques.items()))
        mitre = f'<section><h2>MITRE ATT&amp;CK techniques</h2><ul class="chips">{chips}</ul></section>'

    auth = "".join(
        f'<li class="{_AUTH_STATE.get(a[k], "none")}"><b>{k.upper()}</b> {_e(a[k])}</li>' for k in ("spf", "dkim", "dmarc")
    )
    auth_note = "" if a["source"] != "absent" else '<p class="muted">The message carries no authentication headers.</p>'
    message = _rows([
        ("Subject", _e(h["subject"]) or '<span class="muted">(none)</span>'),
        ("From", _code(h["from"])),
        ("Reply-To", ", ".join(_code(r) for r in h["reply_to"]) or '<span class="muted">none</span>'),
        ("Return-Path", _code(h["return_path"])),
        ("Date", _e(h["date"])),
        ("Message-ID", _code(h["message_id"])),
    ])

    body = "".join(_finding(f) for f in findings) or '<p class="muted">No phishing indicators found.</p>'
    defects = ""
    if data.get("defects"):
        defects = f'<p class="muted">Parser notes: {_e(", ".join(data["defects"]))}</p>'

    meta = _rows([
        ("File", _code(source)),
        ("Generated", _e(generated.strftime("%Y-%m-%d %H:%M:%S %Z").strip())),
        ("Indicators", "defanged" if data["defanged"] else "<b>as written: do not click</b>"),
        ("Recipient", "redacted" if data.get("redacted") else "shown"),
    ])

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{_CSP}">
<meta name="referrer" content="no-referrer">
<title>MailSentinel report</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<header class="top">
<h1>MailSentinel report</h1>
<dl class="meta">{meta}</dl>
</header>
<section class="verdict {_e(verdict)}">
<div><span class="label">{_e(_LABELS.get(verdict, verdict))}</span>
<span class="score">score {score}/100</span></div>
<div class="bar"><span style="width:{min(max(score, 0), 100)}%"></span></div>
<p class="muted">Suspicious from {SUSPICIOUS_AT}, likely phishing from {PHISHING_AT}.
{len(findings)} finding{"" if len(findings) == 1 else "s"}.</p>
</section>
<section><h2>Message</h2><dl class="grid">{message}</dl>
<h3>Authentication <small class="muted">({_e(a["source"])})</small></h3><ul class="auth">{auth}</ul>{auth_note}
{defects}</section>
{mitre}
<section><h2>Findings ({len(findings)})</h2>{body}</section>
<section><h2>Indicators</h2>{_indicators(data["iocs"])}</section>
<footer>
<p>The verdict supports a decision; it does not replace the analyst. Every value comes from the
message and is shown as plain text: nothing was opened, run or fetched to build this report.</p>
<p>Generated by MailSentinel {_e(__version__)}</p>
</footer>
</main>
</body>
</html>
"""


_CSS = """
:root {
  --bg: #f6f8fa; --card: #ffffff; --text: #1f2328; --muted: #59636e; --border: #d1d9e0;
  --code: #eff2f5; --link: #0969da;
  --critical: #a40e26; --high: #cf222e; --medium: #9a6700; --low: #0969da;
  --ok: #1a7f37; --bad: #cf222e; --warn: #9a6700;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117; --card: #151b23; --text: #e6edf3; --muted: #9198a1; --border: #3d444d;
    --code: #212830; --link: #4493f8;
    --critical: #ff7b72; --high: #f85149; --medium: #d29922; --low: #58a6ff;
    --ok: #3fb950; --bad: #f85149; --warn: #d29922;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.5 -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; }
main { max-width: 1000px; margin: 0 auto; padding: 32px 16px 48px; }
h1 { font-size: 26px; margin: 0 0 12px; }
h2 { font-size: 18px; margin: 32px 0 12px; }
h3 { font-size: 16px; margin: 18px 0 8px; }
a { color: var(--link); }
code { font: 13px/1.4 ui-monospace, Consolas, "SFMono-Regular", monospace; background: var(--code);
  padding: 1px 5px; border-radius: 4px; overflow-wrap: anywhere; }
.muted { color: var(--muted); }
.meta { display: flex; flex-wrap: wrap; gap: 8px 28px; margin: 0; }
.meta dt { font-size: 12px; color: var(--muted); }
.meta dd { margin: 0; }
.verdict { background: var(--card); border: 1px solid var(--border); border-left: 6px solid var(--muted);
  border-radius: 8px; padding: 16px 20px; margin-top: 24px; }
.verdict.clean { border-left-color: var(--ok); } .verdict.suspicious { border-left-color: var(--warn); }
.verdict.phishing { border-left-color: var(--bad); }
.verdict .label { font-size: 26px; font-weight: 700; margin-right: 12px; }
.verdict.clean .label { color: var(--ok); } .verdict.suspicious .label { color: var(--warn); }
.verdict.phishing .label { color: var(--bad); }
.verdict .score { color: var(--muted); }
.bar { height: 8px; background: var(--code); border-radius: 4px; margin: 10px 0 6px; overflow: hidden; }
.bar span { display: block; height: 100%; background: var(--muted); }
.verdict.clean .bar span { background: var(--ok); } .verdict.suspicious .bar span { background: var(--warn); }
.verdict.phishing .bar span { background: var(--bad); }
.verdict p { margin: 0; font-size: 13px; }
.grid { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 0; }
.grid dt { color: var(--muted); }
.grid dd { margin: 0; min-width: 0; }
.auth { list-style: none; display: flex; flex-wrap: wrap; gap: 8px; padding: 0; margin: 0; }
.auth li { border: 1px solid var(--border); border-radius: 999px; padding: 2px 12px; background: var(--card); }
.auth li.ok { color: var(--ok); border-color: var(--ok); } .auth li.bad { color: var(--bad); border-color: var(--bad); }
.auth li.warn { color: var(--warn); border-color: var(--warn); } .auth li.none { color: var(--muted); }
.chips { list-style: none; display: flex; flex-wrap: wrap; gap: 8px; padding: 0; margin: 0; }
.chips li { background: var(--card); border: 1px solid var(--border); border-radius: 999px; padding: 2px 12px; }
.chips small { color: var(--muted); }
.finding { background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--muted);
  border-radius: 8px; padding: 16px; margin-bottom: 12px; }
.finding.sev-critical { border-left-color: var(--critical); } .finding.sev-high { border-left-color: var(--high); }
.finding.sev-medium { border-left-color: var(--medium); } .finding.sev-low { border-left-color: var(--low); }
.finding header { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.finding h3 { margin: 0; flex: 1; }
.finding dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 12px 0 0; }
.finding dt { color: var(--muted); }
.finding dd { margin: 0; min-width: 0; }
.rule { font-size: 12px; color: var(--muted); }
.badge { font-size: 11px; font-weight: 700; letter-spacing: .05em; padding: 2px 8px; border-radius: 4px;
  color: #fff; background: var(--muted); }
.badge.critical { background: var(--critical); } .badge.high { background: var(--high); }
.badge.medium { background: var(--medium); } .badge.low { background: var(--low); }
@media (prefers-color-scheme: dark) { .badge { color: #0d1117; } }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border);
  border-radius: 8px; font-size: 14px; }
th, td { text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 600; }
td ul { margin: 4px 0 0; padding-left: 18px; }
.hash { font-size: 11px; }
footer { margin-top: 32px; color: var(--muted); font-size: 13px; border-top: 1px solid var(--border); }
@media (max-width: 600px) { .grid, .finding dl { grid-template-columns: 1fr; } }
@media print { body { background: #fff; } .finding { break-inside: avoid; } }
"""

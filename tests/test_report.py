import re
from email.message import EmailMessage
from html.parser import HTMLParser

import pytest
from conftest import email_from

from mailsentinel.analysis import analyze
from mailsentinel.cli import main
from mailsentinel.parser import parse_bytes
from mailsentinel.report import render_html

XSS = '<script>alert(1)</script><img src=x onerror=alert(2)>'


def _hostile_email():
    """A message whose attacker-controlled fields all carry HTML/JS payloads."""
    msg = EmailMessage()
    msg["From"] = f'"PayPal {XSS}" <alerts@account-check.example>'
    msg["To"] = "victim@example.org"
    msg["Subject"] = f"Verify now {XSS}"
    msg["Authentication-Results"] = "mx.example.org; dmarc=fail header.from=account-check.example"
    msg.set_content("Confirm your password within 24 hours.")
    msg.add_alternative(
        '<p><a href="http://203.0.113.9/x?q=&quot;&gt;&lt;script&gt;alert(3)&lt;/script&gt;">'
        "https://www.example.com/&lt;svg onload=alert(4)&gt;</a></p>", subtype="html")
    msg.add_attachment(b"x", maintype="application", subtype="octet-stream",
                       filename="invoice‮fdp.<svg onload=alert(5)>.exe")
    return parse_bytes(msg.as_bytes())


def _report(email=None, **kw) -> str:
    email = email or _hostile_email()
    return render_html(analyze(email).to_dict(**kw), source="samples/<b>x</b>.eml")


REPORT_TAGS = {"html", "head", "meta", "title", "style", "body", "main", "header", "h1", "h2", "h3", "dl", "dt", "dd",
               "section", "div", "span", "p", "small", "ul", "li", "b", "code", "a", "article", "footer",
               "table", "thead", "tbody", "tr", "th", "td"}


class _Tags(HTMLParser):
    """Parse the page the way a browser does and record every real tag and attribute."""

    def __init__(self):
        super().__init__()
        self.tags, self.attrs = set(), set()

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        self.attrs.update(name for name, _ in attrs)


def test_no_markup_from_the_message_survives():
    page = _report()
    parsed = _Tags()
    parsed.feed(page)
    # Only the report's own tags exist: no script, img or svg, and no event handler attribute.
    assert parsed.tags <= REPORT_TAGS
    assert not any(a.startswith("on") for a in parsed.attrs)
    # The payloads are still there for the analyst to read, as escaped text.
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "onerror=alert(2)&gt;" in page
    assert "&lt;b&gt;x&lt;/b&gt;" in page               # the file name is escaped too


def test_strict_content_security_policy():
    page = _report()
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1)
    assert "default-src 'none'" in csp
    assert "script-src" not in csp                      # falls back to 'none'
    assert "form-action 'none'" in csp
    assert '<meta name="referrer" content="no-referrer">' in page


def test_indicators_are_text_never_links():
    page = _report()
    hrefs = re.findall(r'href="([^"]+)"', page)
    assert hrefs and all(h.startswith("https://attack.mitre.org/techniques/") for h in hrefs)


def test_indicators_are_defanged_by_default():
    page = _report()
    assert "hxxp[://]203[.]0[.]113[.]9" in page
    assert "http://203.0.113.9" not in page
    assert "defanged" in page


def test_no_defang_shows_raw_indicators_still_as_text():
    page = _report(safe=False)
    assert "http://203.0.113.9" in page
    assert 'href="http://203.0.113.9' not in page
    assert "do not click" in page


def test_bidi_override_is_made_visible():
    page = _report()
    assert "‮" not in page
    assert "&lt;U+202E&gt;" in page


def test_redaction_applies_to_the_report():
    msg = email_from({"From": "news@example.com", "To": '"Maria Silva" <maria.silva@example.org>',
                      "Subject": "Maria, your weekly news"},
                     "Unsubscribe: https://example.com/u?e=maria.silva%40example.org\n")
    page = _report(msg, safe=False, redact=True)
    assert "maria" not in page.lower()
    assert "[redacted]" in page


def test_findings_mitre_and_verdict_are_shown():
    page = _report()
    assert "Likely phishing" in page
    assert "MAIL-AUTH-003" in page and "MAIL-BODY-001" in page and "MAIL-ATT-005" in page
    assert 'href="https://attack.mitre.org/techniques/T1566/002/"' in page
    assert "SHA-256" in page


def test_clean_message_report():
    page = _report(email_from({"From": "a@example.org", "Subject": "Lunch"}, "See you at noon.\n"))
    assert "Clean" in page
    assert "No phishing indicators found." in page
    assert "no authentication headers" in page


@pytest.mark.parametrize("name", ["phish-brand-spoof.eml", "legit-invoice.eml"])
def test_cli_writes_the_report(samples, tmp_path, capsys, name):
    out = tmp_path / "report.html"
    main([str(samples / name), "--html", str(out)])
    assert "HTML report written to" in capsys.readouterr().err
    page = out.read_text(encoding="utf-8")
    assert page.startswith("<!doctype html>")
    assert "MailSentinel report" in page


def test_cli_report_write_error_exits_2(samples, tmp_path, capsys):
    assert main([str(samples / "legit-invoice.eml"), "--html", str(tmp_path / "missing" / "r.html")]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_message_id_is_defanged_in_json():
    d = analyze(email_from({"From": "a@example.org", "Message-ID": "<1@mail.example.org>"}, "x\n")).to_dict()
    assert d["headers"]["message_id"] == "<1[@]mail[.]example[.]org>"

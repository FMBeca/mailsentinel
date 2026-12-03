"""What the message asks the reader to do (English and Portuguese).

    MAIL-BODY-001  Asks for a password, code, card or personal data      Medium, High with pressure   T1598
    MAIL-BODY-002  Asks to pay into new or changed bank details           High                         T1657

A sentence counts only when it asks for the data ("reply with your password", "confirme o
seu código"): mentioning a password is not enough, and sentences that say the opposite ("we
will never ask for your password") are skipped. For one-time codes only handing the code to
someone counts, since legitimate mail tells you to enter a code it has just sent.

On its own, a request for data scores below the "suspicious" threshold (password resets and
"update your details" notices exist); with a deadline or a threat ("within 24 hours", "your
account will be suspended") it becomes a strong signal. T1657 is Financial Theft: the classic
business email compromise, where a "supplier" announces a new bank account.
"""
from __future__ import annotations

import re
import unicodedata

from mailsentinel import phrases
from mailsentinel.models import Finding, ParsedEmail, Severity
from mailsentinel.urls import visible_text

PHISHING_FOR_INFO = "T1598"
FINANCIAL_THEFT = "T1657"
MAX_EVIDENCE = 160


def _any(words: tuple[str, ...]) -> re.Pattern:
    return re.compile(r"(?<![\w-])(?:" + "|".join(words) + r")(?![\w-])")


SENSITIVE = _any(phrases.SENSITIVE)
CODES = _any(phrases.CODES)
REQUEST = _any(phrases.REQUEST)
GIVE = _any(phrases.GIVE)
NEGATION = _any(phrases.NEGATION)
URGENCY = _any(phrases.URGENCY)
PAYMENT_CHANGE = _any(phrases.PAYMENT_CHANGE)


def normalise(text: str) -> str:
    """Lowercase, without accents, one space between words."""
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    return " ".join(text.lower().split())


def sentences(email: ParsedEmail) -> list[tuple[str, str]]:
    """(original, normalised) sentences of the subject and both bodies, without repeats."""
    raw = "\n".join([email.subject, email.text_body, visible_text(email.html_body) if email.html_body else ""])
    seen: dict[str, str] = {}
    for part in re.split(r"(?<=[.!?])\s+|\n+", raw):
        original = " ".join(part.split())
        key = normalise(original)
        if key and key not in seen:
            seen[key] = original
    return [(original, key) for key, original in seen.items()]


def _evidence(text: str) -> str:
    return text if len(text) <= MAX_EVIDENCE else text[:MAX_EVIDENCE - 3] + "..."


def detect(email: ParsedEmail) -> list[Finding]:
    asks, urgent, pay = [], [], []
    for original, s in sentences(email):
        if URGENCY.search(s):
            urgent.append(original)
        if PAYMENT_CHANGE.search(s):
            pay.append(original)
        if NEGATION.search(s):
            continue
        if (SENSITIVE.search(s) and REQUEST.search(s)) or (CODES.search(s) and GIVE.search(s)):
            asks.append(original)

    findings: list[Finding] = []
    if asks:
        details = {"request": _evidence(asks[0])}
        if urgent:
            details["pressure"] = _evidence(urgent[0])
            findings.append(Finding("MAIL-BODY-001", "Asks for credentials or personal data under time pressure or threat",
                                    Severity.HIGH, 30, PHISHING_FOR_INFO, details))
        else:
            findings.append(Finding("MAIL-BODY-001", "Asks for credentials, codes or personal data",
                                    Severity.MEDIUM, 15, PHISHING_FOR_INFO, details))
    if pay:
        findings.append(Finding("MAIL-BODY-002", "Asks to pay into new or changed bank details (possible BEC fraud)",
                                Severity.HIGH, 25, FINANCIAL_THEFT, {"request": _evidence(pay[0])}))
    return findings

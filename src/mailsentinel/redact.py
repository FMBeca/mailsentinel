"""Remove the recipient's identity from the output before it is shared.

Reported phishing often ends up in a ticket or a chat. The analysis itself does not need to
say who received the message, but the output can still give it away:

    https://news.example.com/unsubscribe?email=maria.silva%40example.org   (address in a link)
    Maria, your account has been limited                                    (name in the subject)
    Maria, your account has been limited.eml                                (Gmail names the file after it)

With --redact, every address the message was delivered to (To, Cc, Delivered-To, X-Original-To),
in its plain, defanged and URL-encoded forms, the distinctive part before the "@", and the words
of the recipients' display names are replaced with [redacted]. The sender's address is never
redacted: it is the evidence.

A first name that appears only in the subject (the To line holding just an address) cannot
be known from the headers: pass it with --redact-also.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from mailsentinel.models import ParsedEmail

MASK = "[redacted]"

# Local parts too common to be a person's identifier; redacting them everywhere would also
# hit ordinary words in URLs and text.
_GENERIC_LOCAL = frozenset({
    "info", "admin", "contact", "support", "help", "mail", "email", "user", "users", "office",
    "team", "sales", "billing", "finance", "accounts", "hello", "noreply", "no-reply", "news",
    "newsletter", "service", "security", "postmaster", "webmaster", "root",
})
_AT = r"(?:@|\[@\]|%40|%2540)"
_DOT = r"(?:\.|\[\.\])"


def _address_pattern(address: str) -> re.Pattern:
    local, _, domain = address.rpartition("@")
    labels = [re.escape(label) for label in domain.split(".")]
    return re.compile(re.escape(local) + _AT + _DOT.join(labels), re.IGNORECASE)


def _word_pattern(word: str) -> re.Pattern:
    return re.compile(rf"(?<![\w]){re.escape(word)}(?![\w])", re.IGNORECASE)


@dataclass
class Redactor:
    patterns: list[re.Pattern] = field(default_factory=list)

    @classmethod
    def for_email(cls, email: ParsedEmail, extra: tuple[str, ...] = ()) -> Redactor:
        """Patterns for the message's recipients, plus any extra words (a first name the headers
        do not carry, for example)."""
        recipients = email.recipients + email.delivered_to
        sender = email.from_.address.lower() if email.from_ else ""
        addresses = {a.address.lower() for a in recipients if a.address.lower() != sender}
        words: set[str] = set()
        for a in recipients:
            if a.address.lower() == sender:
                continue
            local = a.address.rpartition("@")[0].lower()
            if len(local) >= 4 and local not in _GENERIC_LOCAL:
                words.add(local)
            words.update(w.lower() for w in re.findall(r"[^\W\d_]{3,}", a.display_name))
        words.update(w.strip().lower() for w in extra if w.strip())
        # Longest first, so a full address is replaced before the parts it contains.
        patterns = [_address_pattern(a) for a in sorted(addresses, key=len, reverse=True)]
        patterns += [_word_pattern(w) for w in sorted(words, key=len, reverse=True)]
        return cls(patterns)

    def text(self, value: str) -> str:
        for pattern in self.patterns:
            value = pattern.sub(MASK, value)
        return value

    def tree(self, value):
        """Redact every string inside a JSON-like structure (dict keys stay as they are)."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {k: self.tree(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.tree(v) for v in value]
        return value

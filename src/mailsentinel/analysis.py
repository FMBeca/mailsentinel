"""Run every detector on a message and turn the findings into a verdict."""
from __future__ import annotations

from dataclasses import dataclass, field

from mailsentinel import files
from mailsentinel.defang import defang, defang_ip
from mailsentinel.detectors import attachments as attachment_rules
from mailsentinel.detectors import authentication, content, links, lookalike, sender
from mailsentinel.models import Finding, ParsedEmail, Verdict
from mailsentinel.redact import Redactor

# The score is the sum of the findings' points, capped at 100. These thresholds mean:
# one strong signal (e.g. DMARC fail) makes a message suspicious; two strong signals, or
# one strong plus some weaker ones, make it likely phishing.
SUSPICIOUS_AT = 20
PHISHING_AT = 50
MAX_SCORE = 100

# Finding details that are file names or hashes: defanging would turn "invoice.pdf" into "invoice[.]pdf".
# "request" and "pressure" are sentences from the message: shown as written (URLs in them are
# still defanged by the link findings and IOCs).
PLAIN_DETAILS = frozenset({"files", "archive_contents", "reason", "real_type"})


def verdict_for(score: int) -> Verdict:
    if score >= PHISHING_AT:
        return Verdict.PHISHING
    if score >= SUSPICIOUS_AT:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN


@dataclass
class Analysis:
    email: ParsedEmail
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(MAX_SCORE, sum(f.score for f in self.findings))

    @property
    def verdict(self) -> Verdict:
        return verdict_for(self.score)

    def received_ips(self) -> list[str]:
        """Relay IPs from the Received chain, oldest hop (closest to the sender) first."""
        seen: list[str] = []
        for hop in reversed(self.email.hops):
            if hop.ip and hop.ip not in seen:
                seen.append(hop.ip)
        return seen

    def sender_domains(self) -> list[str]:
        e = self.email
        domains = [e.from_.domain] if e.from_ else []
        domains += [a.domain for a in e.reply_to]
        if e.return_path_domain:
            domains.append(e.return_path_domain)
        return list(dict.fromkeys(d for d in domains if d))

    def urls(self) -> list[dict[str, str]]:
        """Each distinct URL once, with where it was found and the link text it was shown with."""
        seen: dict[str, dict[str, str]] = {}
        for link in self.email.links:
            entry = seen.setdefault(link.url, {"url": link.url, "host": link.host, "source": link.source, "text": ""})
            if link.text and not entry["text"]:
                entry["text"] = link.text
        return list(seen.values())

    def url_domains(self) -> list[str]:
        return list(dict.fromkeys(u["host"] for u in self.urls() if u["host"]))

    def attachments(self) -> list[dict]:
        return [
            {
                "filename": files.display_name(a.filename),
                "content_type": a.content_type,
                "size": a.size,
                "sha256": a.sha256,
                "inline": a.inline,
                "real_type": a.magic,
                "type_mismatch": files.type_mismatch(a.filename, a.magic),
                "encrypted": a.encrypted,
                "macros": a.has_macros,
                "archive_contents": [files.display_name(n) for n in a.archive_names]
                if files.is_archive(a.filename, a.magic) else [],
            }
            for a in self.email.attachments
        ]

    def to_dict(self, safe: bool = True, redact: bool = False, redact_also: tuple[str, ...] = ()) -> dict:
        """JSON-ready dict. With safe=True every IOC is defanged; with redact=True the recipient's
        addresses and name are removed (see redact.py)."""
        e = self.email
        fang = defang if safe else (lambda s: s)
        ip = defang_ip if safe else (lambda s: s)
        result = {
            "verdict": self.verdict.value,
            "score": self.score,
            "defanged": safe,
            "redacted": redact,
            "headers": {
                "subject": e.subject,
                "from": fang(str(e.from_)) if e.from_ else "",
                "reply_to": [fang(str(a)) for a in e.reply_to],
                "return_path": fang(e.return_path),
                "date": e.date,
                "message_id": fang(e.message_id),     # holds the sending domain
            },
            "authentication": {
                "spf": e.auth.spf,
                "dkim": e.auth.dkim,
                "dmarc": e.auth.dmarc,
                "source": e.auth.source or "absent",
            },
            "findings": [
                {**f.to_dict(), "details": {k: v if k in PLAIN_DETAILS else fang(v) for k, v in f.details.items()}}
                for f in sorted(self.findings, key=lambda f: f.score, reverse=True)
            ],
            "iocs": {
                "received_ips": [ip(x) for x in self.received_ips()],
                "sender_domains": [fang(d) for d in self.sender_domains()],
                "url_domains": [fang(d) for d in self.url_domains()],
                "urls": [{k: fang(v) for k, v in u.items()} for u in self.urls()],
                "attachments": self.attachments(),
            },
            "defects": list(e.defects),
        }
        return Redactor.for_email(e, redact_also).tree(result) if redact else result


def analyze(email: ParsedEmail) -> Analysis:
    findings = (
        authentication.detect(email)
        + sender.detect(email)
        + lookalike.detect(email)
        + links.detect(email)
        + content.detect(email)
        + attachment_rules.detect(email)
    )
    return Analysis(email=email, findings=findings)

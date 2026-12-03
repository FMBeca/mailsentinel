import json

from conftest import email_from, make_eml

from mailsentinel.analysis import analyze
from mailsentinel.cli import main
from mailsentinel.redact import MASK, Redactor

NEWSLETTER = {
    "From": '"Example News" <news@news.example.com>',
    "To": '"Maria Silva" <maria.silva@example.org>',
    "Subject": "Maria, here is what you missed",
}
BODY = (
    "Hello Maria,\n"
    "Read more: https://news.example.com/post/42?ref=mail\n"
    "Unsubscribe: https://news.example.com/unsubscribe?email=maria.silva%40example.org&u=maria.silva\n"
)


def _redacted(headers=NEWSLETTER, body=BODY, safe=True):
    return analyze(email_from(headers, body)).to_dict(safe=safe, redact=True)


def _all_text(d) -> str:
    return json.dumps(d, ensure_ascii=False)


def test_address_in_url_is_redacted_plain_and_encoded():
    text = _all_text(_redacted(safe=False))
    assert "maria.silva%40example.org" not in text
    assert "maria.silva" not in text
    assert "unsubscribe?email=[redacted]" in text


def test_name_in_subject_is_redacted():
    d = _redacted()
    assert d["headers"]["subject"] == f"{MASK}, here is what you missed"
    assert d["redacted"] is True


def test_defanged_address_is_redacted():
    r = Redactor.for_email(email_from(NEWSLETTER, BODY))
    assert r.text("contact maria.silva[@]example[.]org now") == f"contact {MASK} now"


def test_sender_and_other_indicators_are_kept():
    d = _redacted()
    assert d["headers"]["from"] == '"Example News" <news[@]news[.]example[.]com>'
    assert "hxxps[://]news[.]example[.]com/post/42?ref=mail" in [u["url"] for u in d["iocs"]["urls"]]


def test_bcc_recipient_from_delivered_to():
    headers = {**NEWSLETTER, "To": "undisclosed-recipients:;", "Delivered-To": "jdoe1984@example.org"}
    body = "Confirm: https://login.example.net/verify?user=jdoe1984%40example.org&id=jdoe1984\n"
    text = _all_text(_redacted(headers, body, safe=False))
    assert "jdoe1984" not in text


def test_generic_and_short_local_parts_are_not_redacted_elsewhere():
    headers = {"From": "alerts@example.net", "To": "info@example.org, bo@example.org", "Subject": "Bonus info"}
    body = "https://example.net/info?ref=bo\n"
    text = _all_text(_redacted(headers, body, safe=False))
    assert "info?ref=bo" in text          # only full addresses are hidden for these
    assert "Bonus info" in text


def test_sender_writing_to_itself_is_not_redacted():
    headers = {"From": "me@example.org", "To": "me@example.org", "Subject": "note"}
    assert _redacted(headers, "x\n")["headers"]["from"] == "<me[@]example[.]org>"


def test_without_redact_nothing_changes():
    d = analyze(email_from(NEWSLETTER, BODY)).to_dict(safe=False)
    assert d["redacted"] is False
    assert "maria.silva%40example.org" in _all_text(d)


def test_cli_redacts_json_and_file_name(tmp_path, capsys):
    path = tmp_path / "Maria, here is what you missed.eml"
    path.write_bytes(make_eml(NEWSLETTER, BODY))
    assert main([str(path), "--json", "--redact", "--no-defang"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert "Maria" not in out["file"] and out["file"].endswith(f"{MASK}, here is what you missed.eml")
    assert "maria" not in _all_text(out).lower()


def test_cli_table_shows_redaction_note(tmp_path, capsys):
    path = tmp_path / "message.eml"
    path.write_bytes(make_eml(NEWSLETTER, BODY))
    main([str(path), "--redact", "--no-color"])
    out = capsys.readouterr().out
    assert "IOCs (defanged, recipient redacted)" in out
    assert "maria" not in out.lower()


def test_redact_also_hides_a_name_the_headers_do_not_carry(tmp_path, capsys):
    headers = {**NEWSLETTER, "To": "maria.silva@example.org", "Subject": "Ana, here is what you missed"}
    path = tmp_path / "Ana, here is what you missed.eml"
    path.write_bytes(make_eml(headers, BODY))
    assert main([str(path), "--json", "--redact-also", "Ana"]) == 0      # implies --redact
    out = json.loads(capsys.readouterr().out)
    assert out["redacted"] is True
    assert out["file"].endswith(f"{MASK}, here is what you missed.eml")
    assert out["headers"]["subject"] == f"{MASK}, here is what you missed"


def test_redact_also_matches_whole_words_only():
    r = Redactor.for_email(email_from(NEWSLETTER, BODY), extra=("Ana",))
    assert r.text("Ana and Banana") == f"{MASK} and Banana"

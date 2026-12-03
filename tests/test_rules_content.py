import pytest
from conftest import email_from

from mailsentinel.detectors import content
from mailsentinel.models import Severity


def _ids(body: str, subject: str = "Notice", html: str = ""):
    headers = {"From": "a@example.net", "Subject": subject}
    if html:
        mixed = (f"--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
                 f"--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}\r\n--b--\r\n")
        e = email_from(headers, mixed, content_type='multipart/alternative; boundary="b"')
    else:
        e = email_from(headers, body)
    return {f.rule_id: f for f in content.detect(e)}


# --- MAIL-BODY-001: requests for data ---

@pytest.mark.parametrize("body", [
    "Reply to this email with your username and current password.",
    "Please confirm your card number and CVV on the secure page.",
    "Send us the verification code you just received by SMS.",
    "Responda a este email com a sua palavra-passe.",
    "Confirme os dados do cartão para continuar.",
    "Envie-nos o código de verificação que recebeu por SMS.",
    "Indique o seu NIF e a data de nascimento.",
])
def test_requests_for_data_are_found(body):
    f = _ids(body)["MAIL-BODY-001"]
    assert f.mitre_technique == "T1598"
    assert f.severity is Severity.MEDIUM
    assert f.score < 20            # alone, not enough for "suspicious"


@pytest.mark.parametrize("body", [
    "Verify your password within 24 hours or your account will be suspended.",
    "Confirm your login details immediately. Your account has been limited.",
    "Confirme a sua senha nas próximas 24 horas. A sua conta será bloqueada.",
    "Atualize os seus dados pessoais imediatamente para evitar o bloqueio.",
])
def test_request_with_pressure_is_high(body):
    f = _ids(body)["MAIL-BODY-001"]
    assert f.severity is Severity.HIGH
    assert f.score == 30
    assert f.details["pressure"]


def test_accents_and_case_do_not_matter():
    assert "MAIL-BODY-001" in _ids("CONFIRME O CODIGO DE ACESSO.")
    assert "MAIL-BODY-001" in _ids("Confirme o código de acesso.")


def test_request_in_html_body_only():
    html = "<p>Dear customer,</p><p>Please <b>confirm your password</b> on the next page.</p>"
    assert "MAIL-BODY-001" in _ids("", html=html)


def test_paragraphs_are_not_glued_together():
    # "confirm" in one paragraph and "password" in another are not one request.
    html = "<p>Please confirm your attendance</p><p>Password changes are logged</p>"
    assert _ids("", html=html) == {}


@pytest.mark.parametrize("body", [
    "Your verification code is 482913. Enter it to sign in.",               # legitimate one-time code
    "O seu código de verificação é 482913. Introduza-o para entrar.",
    "We will never ask for your password by email.",
    "Nunca lhe pediremos a sua palavra-passe por email.",
    "Never share your PIN with anyone.",
    "Your password was changed on 1 December. If this was you, no action is needed.",
    "Hurry: 50% off, only 24 hours left!",                                  # urgency without a request
    "Confirmas o jantar de sábado às 20h?",                                 # a request, nothing sensitive
    "Payment due by bank transfer to IBAN PT50 0000 0000 0000 0000 0000 0.",
])
def test_legitimate_mail_is_fine(body):
    assert _ids(body) == {}


def test_evidence_is_the_original_sentence_trimmed():
    f = _ids("Hello. " + "Please confirm your password " + "x" * 300 + ".")["MAIL-BODY-001"]
    assert f.details["request"].startswith("Please confirm your password")
    assert len(f.details["request"]) <= content.MAX_EVIDENCE


def test_subject_is_part_of_the_text():
    assert "MAIL-BODY-001" in _ids("See below.", subject="Action required: confirm your password")


# --- MAIL-BODY-002: changed bank details ---

@pytest.mark.parametrize("body", [
    "Our bank account has changed. Please use the new details for this month's payment.",
    "Please note our new bank details for all future invoices.",
    "Informamos que o nosso IBAN mudou: use o novo IBAN em anexo.",
    "Devido à alteração dos dados bancários, o pagamento deve ser feito para a nova conta bancária.",
])
def test_payment_change_requests(body):
    f = _ids(body)["MAIL-BODY-002"]
    assert f.mitre_technique == "T1657"
    assert f.severity is Severity.HIGH


@pytest.mark.parametrize("body", [
    "Invoice 2026-11 attached. Payment by bank transfer, IBAN as usual.",
    "Os nossos dados bancários mantêm-se: IBAN PT50 0000 0000 0000 0000 0000 0.",
    "You can update your payment method in your account settings.",
])
def test_ordinary_payment_text_is_fine(body):
    assert "MAIL-BODY-002" not in _ids(body)


def test_sentences_are_deduplicated_between_text_and_html():
    body = "Confirm your password now."
    html = "<p>Confirm your password now.</p>"
    assert len(content.sentences(email_from({"From": "a@example.net", "Subject": ""}, body))) == 1
    assert "MAIL-BODY-001" in _ids(body, html=html)

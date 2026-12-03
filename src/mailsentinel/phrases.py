"""Phrases that phishing uses to ask for information, in English and Portuguese.

Text is compared after lowercasing and removing accents ("código" -> "codigo"), so each
phrase is written here once, without accents. Kept as data, like brands.py: extend it with the
wording your organisation sees.
"""
from __future__ import annotations

# Things a legitimate sender does not ask you to send or confirm by email.
SENSITIVE = (
    # credentials
    r"password", r"passcode", r"passphrase", r"pin(?: code| number)?", r"login (?:details|credentials)",
    r"sign[- ]in details", r"credentials", r"username and password", r"security question",
    r"palavra[- ]passe", r"senha", r"codigo de acesso", r"credenciais", r"dados de acesso", r"codigo pin",
    # card and personal data
    r"card number", r"card details", r"cvv", r"cvc", r"expiry date", r"date of birth",
    r"social security number", r"passport number", r"personal details", r"account details",
    r"billing information", r"payment information", r"your details",
    r"numero do cartao", r"dados do cartao", r"codigo cvv", r"data de validade", r"data de nascimento",
    r"nif", r"numero de contribuinte", r"cartao de cidadao", r"dados pessoais", r"os seus dados",
)

# One-time codes: legitimate mail tells you a code ("enter this code"); phishing asks you to give it.
CODES = (
    r"verification code", r"one[- ]time (?:code|password)", r"otp", r"security code", r"authentication code",
    r"(?:2fa|mfa|sms) code", r"codigo de verificacao", r"codigo de confirmacao", r"codigo de seguranca",
    r"codigo (?:sms|que recebeu|recebido)",
)

# Verbs that ask the reader to hand data over or re-enter it.
REQUEST = (
    r"reply(?: to this email)? with", r"respond with", r"send(?: us| me)?", r"provide", r"submit", r"enter",
    r"re-?enter", r"fill in", r"confirm", r"verify", r"validate", r"update", r"share", r"type",
    r"responda(?: a este email)? com", r"envie(?:-nos)?", r"enviar", r"indique", r"introduza", r"insira",
    r"preencha", r"confirme", r"confirmar", r"verifique", r"valide", r"atualize", r"atualizar", r"partilhe",
    r"forneca", r"digite",
)
# For one-time codes only verbs that hand the code to someone else count.
GIVE = (
    r"reply(?: to this email)? with", r"respond with", r"send(?: us| me)?", r"provide", r"share", r"forward",
    r"tell us", r"give us", r"read (?:it|the code) (?:out|back)",
    r"responda(?: a este email)? com", r"envie(?:-nos)?", r"enviar", r"indique", r"partilhe", r"forneca",
    r"reencaminhe", r"diga-nos",
)

# A sentence that says the opposite ("we will never ask for your password") is advice, not a request.
NEGATION = (
    r"never ask", r"will never", r"never share", r"do not share", r"don'?t share", r"never request",
    r"not ask you", r"nunca (?:lhe |vamos |iremos |ira )?(?:pedir|pedimos|solicitar|solicitamos)",
    r"nunca partilhe", r"nao partilhe", r"nunca (?:lhe )?pediremos",
)

# Pressure: deadlines and threats.
URGENCY = (
    r"within \d+ (?:hours?|days?)", r"\d+ hours", r"immediately", r"urgent(?:ly)?",
    r"as soon as possible", r"final notice", r"last warning",
    r"will be (?:suspended|closed|deleted|locked|blocked|terminated|limited|deactivated|disabled)",
    r"(?:account|access) (?:has been |is |was )?(?:suspended|limited|locked|blocked|restricted|disabled)",
    r"avoid (?:permanent )?(?:suspension|closure|deactivation|termination|losing)",
    r"(?:nas|dentro de) (?:proximas )?\d+ horas", r"\d+ horas", r"imediatamente", r"urgente", r"com urgencia",
    r"ultimo aviso", r"aviso final",
    r"sera (?:suspensa|bloqueada|encerrada|cancelada|desativada|eliminada|suspenso|bloqueado|cancelado)",
    r"conta (?:foi |esta )?(?:suspensa|bloqueada|limitada|restringida|desativada)",
    r"evitar o (?:bloqueio|cancelamento|encerramento)",
)

# Business email compromise: "our bank account changed, pay the new one".
PAYMENT_CHANGE = (
    r"(?:new|updated|changed|different) (?:bank(?:ing)?|account|payment|remittance|wire) "
    r"(?:details|account|information|instructions)",
    r"change (?:of|in|to) (?:our |the )?(?:bank(?:ing)?|payment|account) (?:details|account|information|instructions)",
    r"(?:bank|banking) account (?:has |was )?(?:changed|been changed|been updated)",
    r"(?:our|my) (?:bank )?account (?:has |have )?changed",
    r"update (?:your|our) (?:bank|payment) (?:details|records|information)",
    r"(?:novo|nova|novos|novas) (?:iban|nib|conta bancaria|dados bancarios|dados de pagamento|coordenadas bancarias)",
    r"(?:alteracao|mudanca|atualizacao) (?:do|de|dos|da) (?:iban|nib|conta bancaria|dados bancarios|dados de pagamento)",
    r"conta bancaria (?:foi )?(?:alterada|mudou|atualizada)",
)

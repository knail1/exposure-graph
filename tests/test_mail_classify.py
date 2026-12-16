import pytest

from exposure_graph.classify.mail import (
    ACCOUNT_NOTICE, BREACH_NOTICE, LOGIN_CODE, LOOKALIKE_TARGETS, NEWSLETTER, PASSWORD_RESET, PURCHASE,
    SECURITY_NOTICE, SIGNUP, SUSPICIOUS_ACTIVITY, brand_named, impersonated_brand, is_account_evidence,
    is_personal_mail_domain, lookalike_of, subject_categories,
)


@pytest.mark.parametrize("subject,expected", [
    ("Welcome to Spotify!", {SIGNUP}),
    ("Thanks for signing up", {SIGNUP}),
    ("Please verify your email address", {SIGNUP}),
    ("Reset your password", {PASSWORD_RESET}),
    ("Your order #112-4471 has shipped", {PURCHASE}),
    ("Your receipt from Example Store", {PURCHASE}),
    ("Security alert", {SECURITY_NOTICE}),
    ("New sign-in to your account", {SECURITY_NOTICE, ACCOUNT_NOTICE}),
    ("Verify it’s you", {SECURITY_NOTICE}),
    ("Your password was changed", {SECURITY_NOTICE}),
    ("Unusual sign-in activity", {SECURITY_NOTICE, SUSPICIOUS_ACTIVITY}),
    ("2-Step Verification turned off", {SECURITY_NOTICE, SUSPICIOUS_ACTIVITY}),
    ("Notice of Data Security Incident", {BREACH_NOTICE}),
    ("Your information may have been involved in a data incident", {BREACH_NOTICE}),
    ("Your verification code is 482913", {LOGIN_CODE}),
    ("Your Example account has been updated", {ACCOUNT_NOTICE}),
    ("Welcome to the weekly digest", {NEWSLETTER}),
    ("Confirm your subscription", {NEWSLETTER}),
    ("Lunch on Friday?", set()),
    ("", set()),
])
def test_subject_categories(subject, expected):
    assert subject_categories(subject) == expected


def test_breach_headlines_in_bulk_mail_are_not_notices():
    headline = "Data breach at MegaCorp exposes millions"
    assert BREACH_NOTICE in subject_categories(headline)  # a direct email with that wording counts
    assert BREACH_NOTICE not in subject_categories(headline, bulk=True)
    # wording addressed to the reader counts even when sent through a mailing tool
    assert BREACH_NOTICE in subject_categories("Notice of data breach", bulk=True)
    assert subject_categories("Is your password compromised? 5 tips", bulk=True) == set()
    assert BREACH_NOTICE not in subject_categories("Notice of Privacy Practices")


def test_generic_security_wording_in_bulk_mail_is_not_an_alert():
    assert subject_categories("Security alert: update Chrome now", bulk=True) == set()
    assert subject_categories("5 suspicious emails to never open", bulk=True) == set()
    assert SUSPICIOUS_ACTIVITY in subject_categories("Suspicious sign-in prevented")
    assert SECURITY_NOTICE in subject_categories("Unusual sign-in activity", bulk=True)
    assert SECURITY_NOTICE in subject_categories("New sign-in to your account", bulk=True)


def test_account_evidence_excludes_newsletters():
    assert is_account_evidence({SIGNUP})
    assert is_account_evidence({LOGIN_CODE})
    assert not is_account_evidence({NEWSLETTER})
    assert not is_account_evidence(set())


@pytest.mark.parametrize("domain,personal", [
    ("gmail.com", True), ("bob@hotmail.fr", True), ("mail.yahoo.co.uk", True), ("gmx.de", True),
    ("proton.me", True), ("icloud.com", True),
    ("google.com", False), ("accounts.google.com", False), ("spotify.com", False), ("", False),
])
def test_personal_mail_domains(domain, personal):
    assert is_personal_mail_domain(domain) is personal


@pytest.mark.parametrize("display,domain,brand", [
    ("PayPal Service", "paypa1-support.com", "paypal"),
    ("PayPal", "gmail.com", "paypal"),
    ("service@paypal.com", "evil.example", "paypal"),  # address in the display name
    ("PayPa1 Billing", "evil.example", "paypal"),  # digit for letter
    ("PаyPal", "evil.example", "paypal"),  # Cyrillic a
    ("Apple Support", "apple-id-verify.example", "apple"),
    ("Microsoft account team", "outlook-security.example", "microsoft"),
    ("Bank of America Alerts", "boa-alerts.example", "bank of america"),
    ("Chase Bank", "chase-secure.example", "chase"),
])
def test_impersonation(display, domain, brand):
    assert impersonated_brand(display, domain) == brand


@pytest.mark.parametrize("display,domain", [
    ("PayPal", "paypal.com"),  # the real thing
    ("PayPal", "intl.paypal.de"),  # a country domain of the brand
    ("Amazon.com", "amazon.co.uk"),
    ("Microsoft account team", "accountprotection.microsoft.com"),
    ("Bank of America Alerts", "ealerts.bankofamerica.com"),
    ("Wells Fargo Online", "notify.wellsfargo.com"),
    ("The UPS Store", "theupsstore.com"),
    ("Chase", "gmail.com"),  # a friend called Chase
    ("Chase Smith", "gmail.com"),
    ("Big Apple Pizza", "bigapplepizza.example"),
    ("Spotify", "spotify.com"),
    ("Alice Example", "example.com"),
    ("", "example.com"),
])
def test_no_impersonation(display, domain):
    assert impersonated_brand(display, domain) is None


def test_dkim_signature_of_the_brand_is_trusted():
    assert impersonated_brand("PayPal", "mailer.example", signed_by="paypal.com") is None
    assert brand_named("Google Payments") == "google"


@pytest.mark.parametrize("domain,target", [
    ("paypa1.com", "paypal.com"),
    ("arnazon.com", "amazon.com"),  # rn for m
    ("amazom.com", "amazon.com"),  # one typo
    ("g00gle.com", "google.com"),
    ("xn--pypal-4ve.com", "paypal.com"),  # punycode with a Cyrillic a
    ("mail.paypa1.com", "paypal.com"),  # subdomain of the look-alike
])
def test_lookalikes(domain, target):
    assert lookalike_of(domain, LOOKALIKE_TARGETS) == target


@pytest.mark.parametrize("domain", [
    "paypal.com",  # the real domain is not its own look-alike
    "amazon.de",  # same name, country domain
    "apple.co",
    "officer.com",  # office.com is not a target: too many real neighbours
    "chasee.com",  # names under 6 letters only match on look-alike characters
    "spotify.com",
    "notion.so",
    "",
])
def test_no_lookalike(domain):
    assert lookalike_of(domain, LOOKALIKE_TARGETS) is None


def test_lookalike_of_a_users_own_service():
    assert lookalike_of("acmebamk.com", {"acmebank.com"}) == "acmebank.com"
    assert lookalike_of("acmebank.com", {"acmebank.com"}) is None
    assert lookalike_of("acmebank.net", {"acmebank.com"}) is None

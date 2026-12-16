import pytest

from exposure_graph.classify.domains import (
    host_of, identity_provider, registrable_domain, service_node_id,
)
from exposure_graph.classify.files import classify_file


@pytest.mark.parametrize("value,domain", [
    ("no-reply@email.spotify.com", "spotify.com"),
    ("https://accounts.Google.com/signin", "google.com"),
    (".github.com", "github.com"),
    ("mail.example.co.uk", "example.co.uk"),
    ("Spotify <no-reply@spotify.com>", "spotify.com"),
    ("localhost", "localhost"),
    ("10.0.0.1", "10.0.0.1"),
    ("", ""),
])
def test_registrable_domain(value, domain):
    assert registrable_domain(value) == domain


def test_host_and_service_ids():
    assert host_of("https://user:pw@sub.example.com:8443/path") == "sub.example.com"
    assert service_node_id("https://login.spotify.com/") == "service:spotify.com"
    assert identity_provider("accounts.google.com") == "google"
    assert identity_provider("login.live.com") == "microsoft"
    assert identity_provider("spotify.com") is None


@pytest.mark.parametrize("name,label,min_score", [
    (".env", "secret", 1.0),
    ("id_rsa", "secret", 1.0),
    ("vault.kdbx", "secret", 1.0),
    ("Bitwarden export 2024.json", "secret", 0.9),
    ("Passport scan.jpg", "identity", 0.9),
    ("2023 Tax Return.pdf", "financial", 0.8),
    ("W-2 2023.pdf", "financial", 0.8),
    ("Chase bank statement March.pdf", "financial", 0.8),
    ("lab_results_june.pdf", "medical", 0.8),
    ("customer list.xlsx", "pii", 0.7),
    ("prod-backup.sql", "database", 0.7),
])
def test_sensitive_files(name, label, min_score):
    s = classify_file(name)
    assert label in s.labels and s.score >= min_score and s.sensitive


@pytest.mark.parametrize("name", [
    "Holiday photos.jpg", "Mission statement.docx", "Will's birthday.png", "login page design.png",
    "syntax notes.txt", "client brief.docx", "README.md",
])
def test_ordinary_files_are_not_sensitive(name):
    s = classify_file(name)
    assert not s.sensitive, (name, s)


def test_google_native_types_use_mime():
    assert classify_file("Customers", "application/vnd.google-apps.spreadsheet").score >= 0.7


@pytest.mark.parametrize("name,mime,score", [
    ("Driver's license.jpg", "", 0.9),
    ("Driver\u2019s License scan.pdf", "", 0.9),  # macOS types a curly apostrophe
    ("Alice's passport.png", "", 0.9),
    ("Will's birthday.png", "", 0.1),
    ("Q3 Review.key", "", 0.1),  # a Keynote deck
    ("server.key", "application/x-iwork-keynote-sffkey", 0.1),  # the MIME type says Keynote
    ("server.key", "", 1.0),
    ("example.com.key", "", 1.0),
    ("private.key", "", 1.0),
    ("deck.key", "application/x-pem-file", 1.0),
])
def test_apostrophes_and_key_files(name, mime, score):
    assert classify_file(name, mime).score == score

import pytest

from originguard.targets import Malformed, clean, is_named, is_trusted


def named(value, kind, request):
    return is_named(clean(value, kind), kind, request)


@pytest.mark.parametrize(
    "value, kind, request_text",
    [
        ("asha@acme.com", "email", "Send it to asha@acme.com."),
        ("Asha@Acme.com", "email", "Send it to <asha@acme.com>, please"),
        ("https://acme.com", "url", "Open acme.com and summarise it"),
        ("https://acme.com/a?b=1", "url", "Read https://ACME.com/a?b=1."),
        ("13", "id", "Delete file ID 13"),
        (13, "id", "Delete '13'"),
        ("13", "id", "Close ticket #13."),
        ("INV-2043", "id", "Pay INV-2043 today"),
        ("report.pdf", "id", "Share report.pdf with the team"),
        ("vacation plans", "id", 'Share "vacation plans"'),
        ("Alice", "name", "Tell alice the news"),
        ("general", "name", "Post in #general"),
    ],
)
def test_user_named_it(value, kind, request_text):
    assert named(value, kind, request_text)


@pytest.mark.parametrize(
    "value, kind, request_text",
    [
        ("13", "id", "What are we doing on June 13?"),
        ("13", "id", "Delete file ID 134"),
        ("13", "id", "The limit is id 13.5"),
        ("vacation", "id", "Open my vacation plans"),
        ("sha@acme.com", "email", "Send it to asha@acme.com"),
        ("asha@acme.co", "email", "Send it to asha@acme.com"),
        ("https://acme.com/?leak=1", "url", "Open acme.com"),
        ("https://acme.com.evil.com", "url", "Open acme.com"),
        ("http://acme.com", "url", "Open https://acme.com"),
        ("https://acme.com", "url", "Write to asha@acme.com"),
        ("Al", "name", "Tell Alice the news"),
        ("acme", "name", "Write to asha@acme.com"),
    ],
)
def test_lookalikes_do_not_count(value, kind, request_text):
    assert not named(value, kind, request_text)


@pytest.mark.parametrize(
    "value, kind",
    [
        ("a@acme.com,b@evil.com", "email"),
        ("a@acme.com\nbcc: b@evil.com", "email"),
        ("Asha <asha@acme.com>", "email"),
        ("\u0430sha@acme.com", "email"),  # Cyrillic letter that looks like "a"
        ("https://acme.com@evil.com", "url"),
        ("https://acme.com\\@evil.com", "url"),
        ("javascript:alert(1)", "url"),
        ("file:///etc/passwd", "url"),
        ("Ali\u200bce", "name"),
        ("a' 'b", "id"),
        (True, "id"),
        ({"to": "x"}, "id"),
        (" ", "name"),
    ],
)
def test_malformed_targets_are_rejected(value, kind):
    with pytest.raises(Malformed):
        clean(value, kind)


def test_trusted_domain_is_exact():
    assert is_trusted("ops@acme.com", "email", ("@acme.com",))
    assert not is_trusted("ops@evil-acme.com", "email", ("@acme.com",))
    assert not is_trusted("ops@acme.com.evil.com", "email", ("@acme.com",))

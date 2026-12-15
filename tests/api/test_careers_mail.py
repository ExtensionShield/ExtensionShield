"""Careers application mail: who receives it and how the address is shown."""

import sys
import types

import pytest

from extension_shield.api import main as api

APPLICATION = {
    "full_name": "Synthetic Applicant",
    "email": 'applicant"<b>x</b>@example.test',
    "role_id": None,
    "linkedin_url": None,
    "github_url": None,
    "resume_link": None,
    "note": None,
}


@pytest.fixture(name="sent")
def capture_mail(monkeypatch):
    """Replace the Resend client with one that records messages."""
    sent = []
    fake = types.SimpleNamespace(api_key=None, Emails=types.SimpleNamespace(send=sent.append))
    monkeypatch.setitem(sys.modules, "resend", fake)
    monkeypatch.setenv("RESEND_API_KEY", "re_test_value")
    monkeypatch.delenv("CAREERS_CONFIRM_TO_APPLICANT", raising=False)
    monkeypatch.delenv("CAREERS_NOTIFY_EMAIL", raising=False)
    return sent


def test_team_mail_only_by_default(sent):
    """Assert only the team is mailed unless the confirmation is switched on."""
    api._send_careers_apply_email(dict(APPLICATION))  # pylint: disable=protected-access
    assert [m["to"] for m in sent] == [["careers@extensionshield.com"]]


def test_address_is_escaped_in_team_mail(sent):
    """Assert the applicant's address is shown as text."""
    api._send_careers_apply_email(dict(APPLICATION))  # pylint: disable=protected-access
    html = sent[0]["html"]
    assert "<b>x</b>" not in html
    assert "&lt;b&gt;x&lt;/b&gt;" in html


@pytest.mark.parametrize("value", ["true", "1", "yes"])
def test_confirmation_when_switched_on(sent, monkeypatch, value):
    """Assert the confirmation goes out only when configured."""
    monkeypatch.setenv("CAREERS_CONFIRM_TO_APPLICANT", value)
    api._send_careers_apply_email(dict(APPLICATION))  # pylint: disable=protected-access
    assert [m["to"] for m in sent] == [["careers@extensionshield.com"], [APPLICATION["email"]]]

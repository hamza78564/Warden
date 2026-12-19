"""Account protection: two-step sign-in status from Google / Microsoft, breached addresses from HIBP (all faked)."""
import pytest

from warden.connectors import accounts
from warden.connectors.email import EmailError


def test_google_users_two_step(monkeypatch):
    monkeypatch.setattr(accounts, "google_access_token", lambda cfg: "tok")
    pages = iter([{"users": [{"primaryEmail": "sara@shop.com", "isEnrolledIn2Sv": True},
                             {"primaryEmail": "old@shop.com", "suspended": True}], "nextPageToken": "p2"},
                  {"users": [{"primaryEmail": "ali@shop.com", "isEnrolledIn2Sv": False}]}])
    monkeypatch.setattr(accounts, "http", lambda *a, **k: ({}, next(pages)))
    users = accounts.google_users({})
    assert [(u["email"], u["two_step"]) for u in users] == [("sara@shop.com", True), ("ali@shop.com", False)]
    s = accounts.summarize("google", users)
    assert s["users_total"] == 2 and s["without_2fa"] == ["ali@shop.com"] and s["provider_label"] == "Google Workspace"


def test_google_without_the_new_permission_says_reconnect(monkeypatch):
    monkeypatch.setattr(accounts, "google_access_token", lambda cfg: "tok")
    def refuse(*a, **k):
        raise EmailError("Access was refused. Check that the account is an administrator and the permissions were granted.")
    monkeypatch.setattr(accounts, "http", refuse)
    with pytest.raises(EmailError, match="Connect Google Workspace again"):
        accounts.google_users({})


def test_microsoft_counts_only_real_second_steps(monkeypatch):
    replies = {
        "token": {"access_token": "t"},
        "users": {"value": [{"id": "1", "userPrincipalName": "sara@shop.com", "accountEnabled": True, "userType": "Member"},
                            {"id": "2", "userPrincipalName": "ali@shop.com", "accountEnabled": True},
                            {"id": "3", "userPrincipalName": "guest@x.com", "accountEnabled": True, "userType": "Guest"}]},
        "1": {"value": [{"@odata.type": "#microsoft.graph.passwordAuthenticationMethod"},
                        {"@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod"}]},
        "2": {"value": [{"@odata.type": "#microsoft.graph.passwordAuthenticationMethod"},
                        {"@odata.type": "#microsoft.graph.emailAuthenticationMethod"}]},
    }
    def fake(method, url, **k):
        if "oauth2" in url:
            return {}, replies["token"]
        if url.endswith("/authentication/methods"):
            return {}, replies[url.split("/users/")[1].split("/")[0]]
        return {}, replies["users"]
    monkeypatch.setattr(accounts, "http", fake)
    users = accounts.ms_users({"tenant": "11111111-2222-3333-4444-555555555555", "client_id": "x", "client_secret": "y"})
    assert [(u["email"], u["two_step"]) for u in users] == [("sara@shop.com", True), ("ali@shop.com", False)]


def test_breach_lookup_respects_rate_limits():
    calls, slept = [], []
    def get(url, key):
        calls.append(url)
        if len(calls) == 1:
            return 429, None, {"retry-after": "2"}
        if "sara" in url:
            return 200, [{"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Emails", "Passwords"]}], {}
        return 404, None, {}
    out = accounts.breaches(["sara@shop.com", "ali@shop.com"], "k" * 32, get=get, sleep=slept.append)
    assert out == {"sara@shop.com": [{"name": "Adobe", "date": "2013-10-04", "passwords": True}]}
    assert slept[0] == 2.0 and 6.5 in slept
    with pytest.raises(EmailError, match="refused the API key"):
        accounts.breaches(["a@b.co"], "bad", get=lambda u, k: (401, None, {}), sleep=lambda s: None)


def test_service_check_feeds_health_and_readiness(tmp_path, monkeypatch):
    from warden.service import AI_SCOPE, WardenService
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "Shop", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    st.set_setting(AI_SCOPE, "email_google", {"connected": True, "client_id": "c", "client_secret": "s", "refresh_token": "r"})
    monkeypatch.setattr(accounts, "google_users", lambda cfg: [{"email": "sara@shop.com", "two_step": True},
                                                              {"email": "ali@shop.com", "two_step": False}])
    monkeypatch.setattr(accounts, "breaches", lambda emails, key: {"ali@shop.com": [{"name": "X", "date": "2023-01-01", "passwords": True}]})
    with pytest.raises(ValueError):
        svc.set_hibp_key("t", "me", "not-a-key")
    svc.set_hibp_key("t", "me", "a" * 32)
    assert st.get_setting(AI_SCOPE, "hibp")["key"] == "a" * 32          # sealed at rest, readable here
    svc.check_accounts("t", "me")
    a = svc.account_security("t")
    assert a["users_total"] == 2 and a["without_2fa"] == ["ali@shop.com"] and "ali@shop.com" in a["leaked"]
    titles = [n["title"] for n in st.notifications("t")]
    assert "1 email address(es) found in data breaches" in titles and "1 email account(s) without two-step sign-in" in titles
    md = svc.readiness_report("t", "md").decode()
    assert "| Is two-step sign-in (MFA) required for email? | Partly | 1 of 2 Google Workspace accounts use it |" in md

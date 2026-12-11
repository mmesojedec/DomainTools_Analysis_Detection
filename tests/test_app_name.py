"""The app names itself the same way everywhere: the DomainTools SDK's app_name and every HTTP User-Agent."""
import config
from integrations import bgpdb, credentials, http


def test_app_name_and_user_agent_are_dt_analytics_detection(monkeypatch):
    assert config.APP_NAME == http.USER_AGENT == "dt_analytics_detection"
    assert http.get_session().headers["User-Agent"] == "dt_analytics_detection"
    assert bgpdb._session().headers["User-Agent"] == "dt_analytics_detection"
    seen = {}

    class FakeAPI:
        def __init__(self, username, key, **kwargs):
            seen.update(kwargs)

    import domaintools
    monkeypatch.setattr(domaintools, "API", FakeAPI)
    monkeypatch.setattr(credentials, "load_dtapi_credentials", lambda: ("user", "key"))
    credentials.get_dt_api.cache_clear()
    try:
        credentials.get_dt_api()
    finally:
        credentials.get_dt_api.cache_clear()
    assert seen["app_name"] == "dt_analytics_detection"

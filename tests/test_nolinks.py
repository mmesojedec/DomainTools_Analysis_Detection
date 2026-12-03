"""Investigation data never becomes a clickable link (views/nolinks.py)."""
from streamlit.testing.v1 import AppTest

from views import nolinks
from views.nolinks import no_links


def test_attacker_text_shows_as_code_not_links():
    assert no_links("### www.powertradeenergia.com.br") == "### `www.powertradeenergia.com.br`"
    assert no_links("Issued by www.example.org · Valid · SHA-256 `a4f9ea31…`") == \
        "Issued by `www.example.org` · Valid · SHA-256 `a4f9ea31…`"
    assert no_links("**https://evil.test/login?a=1**, then") == "**`https://evil.test/login?a=1`**, then"
    assert no_links("[click me](https://evil.test)") == "[click me]\\(`https://evil.test`)"
    assert no_links("admin@evil.test") == "`admin@evil.test`"
    assert no_links("names `www.example.org` and evil.test") == "names `www.example.org` and evil.test"
    assert no_links(":material/info: Valid 2026-11-27 to 2036-11-24.") == ":material/info: Valid 2026-11-27 to 2036-11-24."


def test_the_apps_own_links_stay_links():
    assert no_links("See the **[Documentation](/docs?doc=readme)**.") == "See the **[Documentation](/docs?doc=readme)**."
    irisql = "Fields: [IrisQL reference](https://docs.domaintools.com/api/iris/investigate/irisql/)."
    assert no_links(irisql) == irisql
    assert no_links("[x](https://domaintools.com.evil.test/)") == "[x]\\(`https://domaintools.com.evil.test/`)"
    assert no_links("[x](http://docs.domaintools.com/)") == "[x]\\(`http://docs.domaintools.com/`)"   # not https


def test_html_tags_are_kept_and_text_around_them_guarded():
    body = '<span class="pill">High</span> www.evil.test'
    assert no_links(body, html=True) == '<span class="pill">High</span> `www.evil.test`'


def _page():
    import streamlit as st
    st.markdown("Issued by www.evil.test")
    st.sidebar.caption("Contact admin@evil.test")
    st.columns(2)[0].markdown("[open](https://evil.test)")
    st.info("See https://evil.test/a")
    with __import__("views.nolinks", fromlist=["trusted"]).trusted():
        st.markdown("[guide](https://example.org/guide)")
    st.markdown('<div class="x">www.inside-html.test</div>', unsafe_allow_html=True)


def test_every_markdown_call_is_guarded():
    nolinks.install()
    at = AppTest.from_function(_page).run()
    assert not at.exception
    texts = [m.value for m in at.markdown] + [c.value for c in at.caption] + [i.value for i in at.info] + \
        [c.value for c in at.sidebar.caption]
    assert "Issued by `www.evil.test`" in texts
    assert "Contact `admin@evil.test`" in texts
    assert "[open]\\(`https://evil.test`)" in texts
    assert "See `https://evil.test/a`" in texts
    assert "[guide](https://example.org/guide)" in texts                    # trusted: app-written
    assert '<div class="x">www.inside-html.test</div>' in texts             # an HTML block is not autolinked

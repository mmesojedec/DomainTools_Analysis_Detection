"""Threat profile page controls: a pick opens a profile at once and is cleared, Clear empties the box, another run
starts afresh, and links from other pages open their value."""
from streamlit.testing.v1 import AppTest


def _app():
    def page():
        import streamlit as st

        from views import threat_profile_view as tpv
        action = st.session_state.pop("action", None)
        if action == "pick":
            st.session_state[tpv.PICK_KEY] = "45.1.2.3"
            tpv._picked(tpv.PICK_KEY)
        elif action == "clear":
            tpv._clear_query()
        tpv._same_run()
        if tpv.PENDING_KEY in st.session_state:
            st.session_state[tpv.QUERY_KEY] = st.session_state.pop(tpv.PENDING_KEY)
        st.session_state["seen"] = (st.session_state.get(tpv.QUERY_KEY), st.session_state.get(tpv.PICK_KEY))
    return AppTest.from_function(page)


def test_a_pick_opens_its_profile_and_is_cleared():
    at = _app()
    at.session_state["run_created"] = "run-1"
    at.session_state["action"] = "pick"
    at.run(timeout=30)
    assert at.session_state["seen"] == ("45.1.2.3", None)   # the picker shows nothing picked: never resent


def test_clear_empties_the_box_and_another_run_starts_afresh():
    from views import threat_profile_view as tpv
    at = _app()
    at.session_state["run_created"] = "run-1"
    at.session_state[tpv.PENDING_KEY] = "a.com"   # opened from another page (open_button / open_threat_profile)
    at.run(timeout=30)
    assert at.session_state["seen"][0] == "a.com"
    at.session_state["action"] = "clear"
    at.run(timeout=30)
    assert at.session_state["seen"][0] == ""
    at.session_state[tpv.QUERY_KEY] = "b.com"
    at.session_state[tpv.RECENT_KEY] = ["b.com"]
    at.session_state["run_created"] = "run-2"   # another run loaded: no profile carried over
    at.run(timeout=30)
    assert at.session_state["seen"][0] == "" and at.session_state[tpv.RECENT_KEY] == []

"""
Shared layout of the IrisQL and CertsQL pages: the query on the left, the same search as code and the last search's
status on the right, results full width below. The code is built from the editor's text, so it follows what is typed
without any request.
"""
import streamlit as st

from views import ui

CODE_HEIGHT = 330   # about the editor plus its options, so both columns end near the same line


def split():
    """(left, right) columns of the top half; they stack on narrow screens."""
    return st.columns([11, 9], gap="medium")


FETCH_MODES = ("Up to", "All matches")


def fetch_count(container, noun, key, default, limit, every, page_size, request):
    """
    How many results to fetch: a number (*Up to*, at most `limit`) or every match (*All matches*: page after page
    until the last one, stopping at `every` as a safety net). Either way the pages stop at that count: the search
    never waits for more than it asked for. Returns the count. `key` holds the number, `key`_mode the choice.
    """
    mode_key = f"{key}_mode"
    if st.session_state.get(mode_key) not in FETCH_MODES:
        st.session_state[mode_key] = FETCH_MODES[0]
    st.session_state.setdefault(key, default)
    with container:
        mode = st.segmented_control(
            f"{noun.capitalize()} to fetch", FETCH_MODES, key=mode_key,
            help=f"**Up to**: pages of {page_size:,} {noun} are requested until this many (each page is one "
                 f"{request}); with a number up to {page_size:,} that is a single request, like a curl with `limit`. "
                 f"**All matches**: every page until the last match, stopping at {every:,} {noun}.")
        if mode == FETCH_MODES[1]:
            st.caption(f"Every match, {page_size:,} per request, up to {every:,} {noun}: a broad search takes many "
                       "requests and a while.")
            return every
        return st.number_input(f"{noun.capitalize()} to fetch (number)", min_value=1, max_value=limit, step=100,
                               key=key, label_visibility="collapsed")


COMMAND_ORDER = ("Python SDK CLI", "Python SDK", "curl")   # core.cert_commands.ORDER: the SDK first, curl the fallback
SDK_HELP = ("**Python SDK CLI** / **Python SDK**: the DomainTools Python SDK 1.x (`pip install "
            "\"domaintools_python_sdk>=1,<2\"`), its `domaintools` command or a script; **curl**: the same request "
            "without the SDK.")


def _ordered(commands):
    return sorted(commands, key=lambda name: (COMMAND_ORDER.index(name) if name in COMMAND_ORDER else len(COMMAND_ORDER),
                                              name))


def code_panel(commands, key, height=CODE_HEIGHT, title="The same search outside the app"):
    """The same search outside the app: one tab per command (the Python SDK first, then curl), each scrolling inside
    a fixed height."""
    st.markdown(f"**{title}**",
                help="Built from the request as the app sends it (showing it makes no request). The commands read "
                     "your key from an environment variable; no credential value is shown. " + SDK_HELP)
    order = _ordered(commands)
    for tab, name in zip(st.tabs(order, key=f"{key}_code_tabs"), order):
        with tab, st.container(height=height, border=False):
            python = name.startswith("Python") and "CLI" not in name
            st.code(commands[name], language="python" if python else "bash", wrap_lines=not python)


def commands_expander(commands, key, label="The same lookup outside the app"):
    """A request's commands (Python SDK CLI, Python SDK, curl) in an expander: one tab each, the SDK first."""
    with st.expander(label, icon=":material/terminal:"):
        st.caption("Keys come from the environment ($DT_CERT_API_KEY, else $DT_API_KEY); no credential value is "
                   "shown. " + SDK_HELP)
        order = _ordered(commands)
        for tab, name in zip(st.tabs(order, key=f"{key}_cmd_tabs"), order):
            with tab:
                python = name.startswith("Python") and "CLI" not in name
                st.code(commands[name], language="python" if python else "bash", wrap_lines=not python)


def last_search_card(state, typed_query, facts, label):
    """
    The last search in a few words (`facts`: short strings), and a warning when the query was edited since, so the
    results below no longer match the editor.
    """
    with st.container(border=True):
        st.markdown(f"**Last search** · {label}")
        st.caption(" · ".join(facts))
        if typed_query.strip() != state["query"].strip():
            st.caption(":material/warning: The query was edited after this search: the results below are still "
                       "from the earlier query. Click Search to update them.")
        with st.expander("Query of these results", icon=":material/code:"):
            st.code(state["query"], language="text")


def tiles(items, per_row=4):
    """Metric tiles: (label, value, help) items, `per_row` to a row."""
    items = [item for item in items if item is not None]
    for start in range(0, len(items), per_row):
        for column, (label, value, help) in zip(st.columns(per_row), items[start:start + per_row]):
            ui.tile(column, label, value, help=help)

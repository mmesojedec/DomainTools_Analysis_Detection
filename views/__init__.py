"""Streamlit dashboard views (one module per investigation lens)."""
from views import nolinks

nolinks.install()   # investigation data is attacker-written: no Markdown the app draws may turn it into a link

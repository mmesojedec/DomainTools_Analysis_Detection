"""
Suggested hunt on the Hunt map: where to start (the indicators the open alerts point at, in order), the hunt tree
this run would probably grow (its best leads, scored, with a look-ahead of what each would bring), and the leads set
aside with the reason. Local data only: nothing here makes an API call until a button is clicked.
"""
import pandas as pd
import streamlit as st

from core.helpers import md_escape
from core.hunt_plan import (
    BRANCHES,
    LOOKAHEAD,
    followed,
    lookahead,
    plan_items,
    saved_plan,
    score_leads,
    sightings_index,
    start_order,
)
from core.hunt_result import followed_values, norm
from core.hunt_tree import hunt_members, hunt_root
from core.persistence import load_all_runs, save_run_plan
from core.triage import open_alerts
from views import ui
from views.hunt_actions import PIVOT_RESULTS_KEY, analyze_button, current_run_id, iris_button
from views.indicator_view import show_indicator
from views.pivot_view import dataset_pivots

TOP_RUN = 3   # leads analyzed together by "Analyze the top 3 as one run"
KIND_LABELS = {"JA4X": "JA4X", "Certificate": "certificate", "IP": "IP", "Host": "host"}


def _context(ds):
    """(saved runs, this run's snapshot or None, runs started from it, values already analyzed in this hunt)."""
    runs = load_all_runs()
    run_id = current_run_id()
    this = next((snapshot for _, snapshot in runs if snapshot.get("id") == run_id), None)
    children = [snapshot for _, snapshot in runs if run_id and (snapshot.get("parent") or {}).get("id") == run_id]
    # values any run of the hunt analyzed or started from, except the runs started from this one (those show as done)
    analyzed = {norm(d) for d in ds.selected_domains}
    if run_id:
        own = {child["id"] for child in children}
        hunt = [snapshot for _, snapshot, _ in hunt_members(runs, hunt_root(runs, run_id)) if snapshot["id"] not in own]
        analyzed |= followed_values(hunt)
    return runs, this, children, analyzed


def _index(ds, runs, this):
    """The saved runs' values by target list, left out this run's own list; kept with the dataset until runs change."""
    key = (len(runs), runs[-1][1].get("id") if runs else None)
    cached = ds.derived.get("hunt_sightings")
    if not cached or cached[0] != key:
        own = {k for k, snapshot in runs if this is not None and snapshot.get("id") == this.get("id")}
        cached = (key, sightings_index(runs, exclude_keys=own))
        ds.derived["hunt_sightings"] = cached
    return cached[1]


def plan(ds, alerts):
    """(scored leads, start order, runs started from this run) for the Summary and the next steps."""
    runs, this, children, analyzed = _context(ds)
    open_ = open_alerts(alerts)
    leads = score_leads(dataset_pivots(ds), open_, analyzed, _index(ds, runs, this))
    steps = start_order(open_, leads, exclude=analyzed)
    if this is not None:   # kept with the run: the Hunt map shows its open suggestions after you move on
        key = next(k for k, snapshot in runs if snapshot is this)
        save_run_plan(key, this["id"], saved_plan(plan_items(steps, leads)))
    return leads, steps, children


def _details(ds, alerts, kind, value, key, container):
    """'Details': the indicator in focus (its records, alerts, sightings and next steps already pointed at it)."""
    if container.button("Details", key=key, icon=":material/zoom_in:", width="stretch",
                        help="Everything this run knows about it, and its next steps (no API call)"):
        show_indicator(ds, alerts, kind, value)


def _render_start(ds, alerts, steps):
    st.markdown("**Start here**", help="The indicators the open alerts name, most severe first. Within a severity, "
                                        "what identifies an operator best comes first: a JA4X, then the certificate, "
                                        "then the IP, then other hosts. An indicator that is also a lead is followed "
                                        "by its shared domains.")
    for step in steps:
        c_text, c_button = st.columns([5, 1.3], vertical_alignment="center")
        if step["kind"] == "Lead":
            lead = step["lead"]
            c_text.markdown(f"{step['step']}. &nbsp;↳ {md_escape(step['why'])}")
            iris_button(lead["Iris Search"], key=f"plan_start_iris::{step['step']}", container=c_button,
                        width="stretch")
            continue
        on = f" on {md_escape(', '.join(step['domains'][:2]))}" if step["domains"] else ""
        c_text.markdown(f"{step['step']}. Confirm the {KIND_LABELS[step['kind']]} `{step['value']}`{on} · "
                        f":gray[{md_escape(step['why'])}]")
        _details(ds, alerts, step["kind"], step["value"], f"plan_start::{step['step']}", c_button)


def _render_branch(ds, alerts, number, lead, children, iris_results, index):
    done = followed(lead, children)
    badge = ":green-badge[followed]" if done else f":blue-badge[score {lead['Score']}]"
    count = f" · {lead['Iris Domains']:,} domains in Iris" if lead["Iris Domains"] else ""
    c_text, c_details, c_analyze, c_iris = st.columns([4, 1, 1, 1.1], vertical_alignment="center")
    c_text.markdown(f"&nbsp;&nbsp;↳ {badge} **{md_escape(lead['Type'])}** `{lead['Value']}`{count}  \n"
                    f"&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;:gray[{md_escape('; '.join(lead['Reasons']))}]")
    _details(ds, alerts, lead["Type"], lead["Value"], f"plan_details::{number}", c_details)
    if done:
        c_analyze.caption("✓ on the map")
    else:
        if lead["Analyze As"]:
            analyze_button([lead["Analyze As"]], f"{lead['Type']} {lead['Value']}", key=f"plan_hunt::{number}",
                           container=c_analyze, label="Analyze", width="stretch", direct=True)
        iris_button(lead["Iris Search"], key=f"plan_iris::{number}", container=c_iris, width="stretch")
    if number < LOOKAHEAD and not done:
        for line in lookahead(lead, iris_results, index):
            st.markdown(f"&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;:gray[⤷ {line}]")


def _render_set_aside(stopped):
    with st.expander(f"Set aside: {len(stopped)} lead(s) not worth following", icon=":material/block:"):
        st.caption("Leads that would fan out into infrastructure many unrelated domains use, or that this hunt already "
                   "analyzed.")
        frame = pd.DataFrame([{"Type": lead["Type"], "Value": lead["Value"], "Iris domains": lead["Iris Domains"],
                               "Why": lead["Stop"]} for lead in stopped])
        st.dataframe(frame, hide_index=True, width="stretch",
                     column_config={"Iris domains": st.column_config.NumberColumn(format="%d"),
                                    "Why": st.column_config.TextColumn(width="large")})


def render_suggested_hunt(ds, alerts, leads, steps, children):
    ui.section("Suggested hunt",
                 help="Ranked from what this run already knows: how few domains share each lead in Iris, which open "
                      "alerts name it, what kind of value it is (certificates, tracker codes and contact emails "
                      "rarely are shared by chance), and whether earlier investigations saw it. A ranking, not a "
                      "prediction of what new lookups will find. Nothing here makes an API call until you click.")
    if steps:
        _render_start(ds, alerts, steps)
    branches = [lead for lead in leads if not lead["Stop"]][:BRANCHES]
    stopped = [lead for lead in leads if lead["Stop"]]
    if not branches:
        st.caption("No lead worth following: every value of these domains is either unique to them or shared "
                   "infrastructure." if leads else "No leads: Iris Investigate found no value these domains share "
                                                    "with other domains.")
    else:
        targets = ", ".join(ds.selected_domains[:3]) + (f" +{len(ds.selected_domains) - 3}"
                                                         if len(ds.selected_domains) > 3 else "")
        st.markdown(f"**The hunt this run would grow** · from **{md_escape(targets)}** (this run)",
                    help="The best leads, as the branches of a hunt tree. Under the first ones, what following them "
                         "would bring, from the Iris count, the saved runs and any Iris search already made on Pivot "
                         "Ranking. A branch you followed is marked and appears on the map above.")
        iris_results = st.session_state.get(PIVOT_RESULTS_KEY) or {}
        index = ds.derived.get("hunt_sightings", (None, {}))[1]
        for number, lead in enumerate(branches):
            _render_branch(ds, alerts, number, lead, children, iris_results, index)
        top = [lead for lead in branches if lead["Analyze As"] and not followed(lead, children)][:TOP_RUN]
        if len(top) > 1:
            analyze_button([lead["Analyze As"] for lead in top],
                           "Suggested hunt: " + ", ".join(f"{lead['Type']} {lead['Value']}" for lead in top),
                           key="plan_hunt_top", label=f"Analyze now (top {len(top)})", direct=True,
                           help="Analyzes the best leads the app can take as targets (IPs, certificates, redirect "
                                "domains) together as one new run, linked to this one on the Hunt map. Live lookups.")
    if stopped:
        _render_set_aside(stopped)

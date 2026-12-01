"""
The run bar: a background run's progress on every page. When a run starts, the page scrolls to the top and shows the
bar with the full lookup checklist under it; the bar stays pinned under the top menu while the analyst scrolls or
opens other pages (Details shows the checklist from anywhere, Stop ends the run after the lookup type in progress).
When the run is done it opens by itself on the page it was started from; elsewhere the bar turns into *Run ready* with
Open, so the analyst is not pulled away from what they are reading.
"""
import time

import streamlit as st

from core import run_jobs
from views.collection_progress import STATE_HELP, checklist_lines, clock, completed_share, running_now, up_next
from views.collection_progress import summary as collection_summary

JOB_KEY = "run_job_id"          # session: the id of this session's background run
OPEN_KEY = "run_job_open"       # session: Open was pressed on a finished run
SCROLL_KEY = "run_job_scroll"   # session: scroll to the top once (the run just started)
QUEUED_KEY = "run_queued"       # session: a run asked for while one was going ({"settings", "direct", "hunt_parent"})
START_KEY = "run_queued_start"  # session: start the queued run now (the going one was stopped)


def start(targets, tracker, collect, context, page, note="", wrap=None):
    """Starts the run in the background and remembers it for this session."""
    job = run_jobs.start(targets, tracker, collect, context, page, note, wrap)
    st.session_state[JOB_KEY] = job.id
    st.session_state[SCROLL_KEY] = True
    st.session_state.pop(QUEUED_KEY, None)
    return job


def session_job():
    """This session's run; a session without one (a reloaded tab) adopts the newest run nobody has opened."""
    if JOB_KEY not in st.session_state:
        job = run_jobs.adoptable()
        if job is not None:
            st.session_state[JOB_KEY] = job.id
        return job
    job = run_jobs.get(st.session_state[JOB_KEY])
    if job is None:
        st.session_state.pop(JOB_KEY, None)
    return job


def forget():
    st.session_state.pop(JOB_KEY, None)
    st.session_state.pop(OPEN_KEY, None)


def should_open(job, page):
    """A finished run opens by itself on the page it was started from, or when Open was pressed."""
    if job is None or job.running or job.stopped or job.error:
        return False
    return st.session_state.pop(OPEN_KEY, False) or job.page == page


def targets_text(targets):
    shown = ", ".join(targets[:2])
    return shown + (f" +{len(targets) - 2}" if len(targets) > 2 else "") if targets else "the targets"


def bar_text(job, rows, now=None):
    """"Run of a.com, b.com +2 · 42% · 1:42 · DNSDB Scout 3/4" (or "· stopping after the current lookup")."""
    now = time.monotonic() if now is None else now
    parts = [f"Run of {targets_text(job.targets)}", f"{int(100 * completed_share(rows))}%",
             clock(now - job.started)]
    if job.stopping:
        parts.append("stopping after the current lookup")
    else:
        parts.append(running_now(rows) or job.label or "starting")
    return " · ".join(p for p in parts if p)


def _style():
    dark = getattr(getattr(st.context, "theme", None), "type", None) == "dark"
    background = "#0e1117" if dark else "#ffffff"
    st.html(f"""<style>
    div[data-testid="stLayoutWrapper"]:has(.st-key-run_bar){{position:sticky;top:3.75rem;z-index:990}}
    .st-key-run_bar{{background:{background};
      border:1px solid rgba(127,127,127,.35);border-radius:10px;padding:6px 12px;
      box-shadow:0 4px 12px rgba(0,0,0,.18)}}
    .st-key-run_bar [data-testid="stProgress"] p{{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
    </style>""")


def _scroll_to_top():
    st.iframe("""<script>
      const doc = window.parent.document;
      let tries = 0;
      const timer = setInterval(() => {
        const bar = doc.querySelector('.st-key-run_bar');
        if (bar || ++tries > 30) {
          clearInterval(timer);
          doc.querySelector('[data-testid="stMain"]')?.scrollTo({top: 0, behavior: 'smooth'});
          doc.querySelector('[data-testid="stAppViewContainer"]')?.scrollTo({top: 0, behavior: 'smooth'});
          window.parent.scrollTo({top: 0, behavior: 'smooth'});
        }
      }, 100);
    </script>""", height=1)


def _checklist(rows, job):
    st.caption(STATE_HELP)
    if job.note:
        st.warning(job.note + ". See the Account page.", icon=":material/block:")
    st.markdown("  \n".join(checklist_lines(rows)) or "Starting...")
    if up_next(rows):
        st.caption(up_next(rows))


def render(page):
    """The run bar of this session's background run (nothing when there is none)."""
    job = session_job()
    if job is None:
        return
    _style()
    if st.session_state.pop(SCROLL_KEY, False):
        _scroll_to_top()
    if job.running:   # two fragments: the bar's own block is what stays pinned (the checklist scrolls away)
        _live_bar(job.id)
        _live_list(job.id, page)
    else:
        _finished(job)


@st.fragment(run_every=1.0)
def _live_bar(job_id):
    job = run_jobs.get(job_id)
    if job is None or not job.running:
        st.rerun()   # finished (or dropped): the whole page reruns to open it or show Run ready
    rows = job.tracker.snapshot()
    with st.container(key="run_bar", horizontal=True, vertical_alignment="center"):
        st.progress(completed_share(rows), text=bar_text(job, rows), width="stretch")
        with st.popover("Details", icon=":material/checklist:"):
            _checklist(rows, job)
        st.button("Stop", icon=":material/stop_circle:", key="run_bar_stop", disabled=job.stopping, on_click=job.stop,
                  help="Stops after the lookup type in progress. Nothing is loaded; the lookups already made stay "
                       "in the lookup cache, so running it again reuses them.")
    queued = st.session_state.get(QUEUED_KEY)
    if queued:
        with st.container(horizontal=True, vertical_alignment="center"):
            st.warning("You asked for another run while this one is going.", icon=":material/pending:")
            st.button("Stop this run and start the new one", key="run_bar_replace", on_click=_replace,
                      args=(job.id,), type="primary")
            st.button("Keep this run", key="run_bar_keep", on_click=st.session_state.pop, args=(QUEUED_KEY, None))


@st.fragment(run_every=1.0)
def _live_list(job_id, page):
    job = run_jobs.get(job_id)
    if job is None or not job.running:
        return
    rows = job.tracker.snapshot()
    with st.expander("Lookups of this run", expanded=job.page == page, icon=":material/checklist:"):
        _checklist(rows, job)


def _replace(job_id):
    job = run_jobs.get(job_id)
    if job is not None:
        run_jobs.discard(job)
    st.session_state[START_KEY] = st.session_state.pop(QUEUED_KEY, None)
    forget()


def _dismiss(job_id):
    job = run_jobs.get(job_id)
    if job is not None:
        run_jobs.discard(job)
    forget()


def _finished(job):
    """A finished run that did not open here: Run ready (Open), or why it stopped."""
    rows = job.tracker.snapshot()
    with st.container(key="run_bar", horizontal=True, vertical_alignment="center"):
        if job.error:
            st.error(f"The run of {targets_text(job.targets)} failed: {job.error}", icon=":material/error:")
        elif job.stopped:
            st.info(f"The run of {targets_text(job.targets)} was stopped after {clock(job.elapsed())}. Nothing was "
                    "loaded; the lookups it made are in the lookup cache.", icon=":material/stop_circle:")
        else:
            st.success(f"Run ready: {targets_text(job.targets)} · {collection_summary(rows)}",
                       icon=":material/task_alt:")
            if not getattr(job, "notified", False):
                job.notified = True
                st.toast(f"Run of {targets_text(job.targets)} is ready.", icon=":material/task_alt:")
            if st.button("Open", key="run_bar_open", type="primary", icon=":material/open_in_new:"):
                st.session_state[OPEN_KEY] = True
                st.rerun()
        st.button("Dismiss", key="run_bar_dismiss", on_click=_dismiss, args=(job.id,),
                  help="Closes the bar" + ("" if job.error or job.stopped else "; the run is not opened (its "
                                                                             "lookups stay in the lookup cache)"))

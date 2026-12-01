"""Background runs (core.run_jobs) and the run bar's text (views.run_panel)."""
import threading
import time
from types import SimpleNamespace

import pytest

from core import run_jobs
from integrations import progress
from integrations.progress import CollectionProgress

PLAN = [{"Key": "iris", "Source": "Iris Investigate", "Lookup": "Domain profile"},
        {"Key": "pdns", "Source": "DNSDB Scout", "Lookup": "Passive DNS"}]


@pytest.fixture(autouse=True)
def no_jobs():
    run_jobs._JOBS.clear()
    yield
    for job in list(run_jobs._JOBS.values()):
        run_jobs.discard(job)
    run_jobs._JOBS.clear()


def _finished(job):
    assert job.done.wait(5)
    return job


def test_a_run_collects_in_the_background_and_is_claimed_once():
    def collect(report):
        progress.start("iris", 2)
        report("Collecting Iris Investigate...")
        progress.finish("iris")
        return SimpleNamespace(targets=["a.com"])
    job = _finished(run_jobs.start(["a.com"], CollectionProgress(PLAN), collect, {"x": 1}, page="recent"))
    assert job.collected.targets == ["a.com"] and job.label == "Collecting Iris Investigate..."
    rows = {row.key: row.state for row in job.tracker.snapshot()}
    assert rows == {"iris": progress.DONE, "pdns": progress.SKIPPED}      # closed: never reached = not needed
    assert run_jobs.adoptable() is job                                      # a reopened tab can pick it up
    assert run_jobs.claim(job) and not run_jobs.claim(job)                  # one session opens it
    assert run_jobs.get(job.id) is None and run_jobs.adoptable() is None


def test_stop_ends_the_run_before_the_next_lookup_type():
    gate = threading.Event()

    def collect(report):
        progress.start("iris", 1)
        gate.wait(5)                 # the lookup type in progress finishes ...
        progress.finish("iris")
        progress.start("pdns", 1)    # ... the next one does not start
        raise AssertionError("not reached")
    job = run_jobs.start(["a.com"], CollectionProgress(PLAN), collect)
    time.sleep(0.05)
    assert run_jobs.running()
    job.stop()
    assert job.stopping
    gate.set()
    _finished(job)
    assert job.stopped and job.collected is None and not job.error and not run_jobs.claim(job)


def test_a_failed_run_says_why_and_a_new_run_replaces_a_going_one():
    def boom(report):
        raise ValueError("no key")
    failed = _finished(run_jobs.start(["a.com"], CollectionProgress(PLAN), boom))
    assert failed.error == "ValueError: no key" and not run_jobs.claim(failed)
    gate = threading.Event()
    first = run_jobs.start(["a.com"], CollectionProgress(PLAN), lambda r: (gate.wait(5), progress.start("iris", 1)))
    second = run_jobs.start(["b.com"], CollectionProgress(PLAN), lambda r: "done")
    assert first.discarded and run_jobs.get(first.id) is None
    gate.set()
    assert _finished(first).stopped and _finished(second).collected == "done"


def test_the_bar_text_names_the_targets_progress_and_what_runs():
    from views.run_panel import bar_text, targets_text
    tracker = CollectionProgress(PLAN)
    tracker.start("pdns", 4)
    for _ in range(3):
        tracker.advance("pdns", SimpleNamespace())
    job = run_jobs.RunJob("x", ["a.com", "b.com", "c.com"], tracker, started=100.0)
    assert targets_text(job.targets) == "a.com, b.com +1"
    assert bar_text(job, tracker.snapshot(), now=202.0) == "Run of a.com, b.com +1 · 35% · 1:42 · DNSDB Scout 3/4"
    tracker.stop_asked.set()
    assert bar_text(job, tracker.snapshot(), now=202.0).endswith("stopping after the current lookup")

"""
Background runs: a collection runs in a worker thread so the analyst keeps using the app (and the run they had open)
while it collects. The page polls the job's progress tracker; when the job is done, the main script thread "claims"
it, finishing the run there (saving, activating the dataset), since only that thread may touch the session.

Jobs live in this process's memory, keyed by id. A session remembers its job's id; a session that has none (the tab
was reloaded or reopened) adopts the newest job nobody has opened yet, so a reload does not lose a run.
"""
import threading
import time
import traceback
import uuid
from dataclasses import dataclass, field

from integrations.progress import Stopped, tracking

ADOPT_SECONDS = 3600   # a reopened tab picks up an unopened job at most this old

_JOBS = {}
_LOCK = threading.Lock()


@dataclass
class RunJob:
    id: str
    targets: list
    tracker: object                     # the run's CollectionProgress (no drawing: the page polls it)
    context: dict = field(default_factory=dict)   # what finishing the run needs (settings, seeds, hunt parent, ...)
    page: str = ""                      # the page the run was started on (it opens there by itself)
    note: str = ""                      # a warning to show with the progress (products not in the account, ...)
    label: str = ""                     # the collector's latest step label
    created: float = field(default_factory=time.time)
    started: float = field(default_factory=time.monotonic)
    ended: float = None
    collected: object = None
    error: str = ""
    stopped: bool = False
    claimed: bool = False
    discarded: bool = False
    done: threading.Event = field(default_factory=threading.Event)

    @property
    def running(self):
        return not self.done.is_set()

    def elapsed(self):
        return (self.ended or time.monotonic()) - self.started

    def stop(self):
        """Ask the run to stop: the lookup type in progress finishes, the next one does not start."""
        self.tracker.stop_asked.set()

    @property
    def stopping(self):
        return self.tracker.stop_asked.is_set() and self.running


def _work(job, collect, wrap):
    try:
        with wrap(), tracking(job.tracker):
            job.collected = collect(lambda label: setattr(job, "label", str(label)))
        job.tracker.close()
    except Stopped:
        job.stopped = True
    except Exception as exc:   # noqa: BLE001 - shown on the run bar; the traceback goes to the server log
        traceback.print_exc()
        job.error = f"{type(exc).__name__}: {exc}"
    finally:
        job.ended = time.monotonic()
        job.done.set()


def start(targets, tracker, collect, context=None, page="", note="", wrap=None):
    """
    Starts `collect(progress)` (returns the collected run; `progress(label)` reports a step) in a worker thread,
    reporting to `tracker`, inside the context manager `wrap()` (e.g. refreshing the cache). Any unfinished job is
    stopped and discarded first: one run at a time.
    """
    from contextlib import nullcontext
    for old in list(_JOBS.values()):
        if old.running:
            discard(old)
    job = RunJob(uuid.uuid4().hex, list(targets), tracker, dict(context or {}), page, note)
    with _LOCK:
        _JOBS[job.id] = job
    threading.Thread(target=_work, args=(job, collect, wrap or nullcontext), name=f"run-{job.id[:8]}",
                     daemon=True).start()
    return job


def get(job_id):
    return _JOBS.get(job_id) if job_id else None


def adoptable():
    """The newest job no session has opened or discarded (for a reopened tab), or None."""
    now = time.time()
    open_jobs = [j for j in _JOBS.values() if not j.claimed and not j.discarded and now - j.created < ADOPT_SECONDS]
    return max(open_jobs, key=lambda j: j.created, default=None)


def claim(job):
    """True once for a job that finished with a result: the caller finishes the run (only one session or rerun
    does). A stopped or failed job has nothing to open: Dismiss on the run bar discards it."""
    with _LOCK:
        if job.claimed or job.discarded or job.running or job.stopped or job.error:
            return False
        job.claimed = True
        _JOBS.pop(job.id, None)
        return True


def discard(job):
    """Stops the job (when it still runs) and forgets it: its result is never opened."""
    job.stop()
    with _LOCK:
        job.discarded = True
        _JOBS.pop(job.id, None)


def running():
    return any(job.running and not job.discarded for job in _JOBS.values())

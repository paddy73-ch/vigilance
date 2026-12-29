"""What the running scan is doing right now, and how long each step took.

One scan runs at a time (pipeline lock), so a single module-level state is enough. The overview polls
``snapshot()`` while a scan runs; ``finish()`` returns the step list that is stored on the scan run
(``ScanRun.phases``) for the scan log.
"""

import logging
import time
from datetime import datetime
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# step key -> label shown in the UI
LABELS = {
    "prepare": "Proxmox abfragen",
    "hosts": "Hosts lesen (SSH)",
    "save": "Ergebnisse speichern",
    "node_host": "Proxmox-Host lesen",
    "osv": "OSV abgleichen",
    "ghsa": "GitHub Advisories abgleichen",
    "tailscale": "Tailscale-Bulletins abgleichen",
    "proxmox": "Proxmox-Advisories abgleichen",
    "debian": "Debian Tracker abgleichen",
    "ubuntu": "Ubuntu abgleichen",
    "kev": "CISA KEV laden",
    "epss": "EPSS laden",
    "nvd": "NVD abgleichen",
    "match": "Funde zuordnen",
    "router": "Router prüfen",
    "pve_cves": "Proxmox VE prüfen",
    "trivy": "Docker-Images mit Trivy prüfen",
}


class _State:
    def __init__(self):
        self.reset()

    def reset(self):
        self.run_id: Optional[int] = None
        self.started: Optional[datetime] = None
        self.steps: List[dict] = []  # {"key", "label", "started_at", "seconds", "detail"}
        self._t0: Dict[str, float] = {}
        self.hosts_total = 0
        self.hosts_done: List[str] = []
        self.hosts_running: List[str] = []


_state = _State()


def start(run_id: Optional[int]) -> None:
    _state.reset()
    _state.run_id = run_id
    _state.started = datetime.utcnow()


def begin(key: str, detail: Optional[str] = None) -> None:
    """A step starts (several may run at the same time, e.g. the CVE sources)."""
    _state._t0[key] = time.monotonic()
    _state.steps = [s for s in _state.steps if s["key"] != key]
    _state.steps.append({"key": key, "label": LABELS.get(key, key), "detail": detail,
                         "started_at": datetime.utcnow().isoformat() + "Z", "seconds": None})


def set_detail(key: str, detail: Optional[str]) -> None:
    """Update the text of a running step (e.g. which Docker image Trivy is checking)."""
    for s in _state.steps:
        if s["key"] == key and s["seconds"] is None:
            s["detail"] = detail


def end(key: str, detail: Optional[str] = None, failed: bool = False) -> None:
    t0 = _state._t0.pop(key, None)
    for s in _state.steps:
        if s["key"] == key and s["seconds"] is None:
            s["seconds"] = round(time.monotonic() - t0, 1) if t0 is not None else 0.0
            if detail is not None:
                s["detail"] = detail
            if failed:
                s["failed"] = True


class step:
    """``async with progress.step("osv"): ...`` or ``with progress.step("save"): ...``"""

    def __init__(self, key: str, detail: Optional[str] = None):
        self.key, self.detail = key, detail

    def __enter__(self):
        begin(self.key, self.detail)
        return self

    def __exit__(self, exc_type, exc, tb):
        end(self.key, failed=exc_type is not None)
        return False

    async def __aenter__(self):
        return self.__enter__()

    async def __aexit__(self, exc_type, exc, tb):
        return self.__exit__(exc_type, exc, tb)


def hosts_queued(total: int) -> None:
    _state.hosts_total += total


def host_started(name: str) -> None:
    _state.hosts_running.append(name)


def host_done(name: str) -> None:
    if name in _state.hosts_running:
        _state.hosts_running.remove(name)
    _state.hosts_done.append(name)


def snapshot() -> Optional[dict]:
    """The running scan's state for the UI, or None when no scan runs."""
    if _state.run_id is None and _state.started is None:
        return None
    running = [s for s in _state.steps if s["seconds"] is None]
    return {
        "run_id": _state.run_id,
        "started_at": _state.started.isoformat() + "Z" if _state.started else None,
        "current": [{"key": s["key"], "label": s["label"], "detail": s["detail"], "started_at": s["started_at"]}
                    for s in running],
        "hosts": {"total": _state.hosts_total, "done": len(_state.hosts_done),
                  "running": list(_state.hosts_running)},
        "steps": [dict(s) for s in _state.steps],
    }


def finish() -> List[dict]:
    """End the scan's progress; returns the steps (with their durations) for the scan log."""
    steps = [{k: v for k, v in s.items() if k != "started_at"} for s in _state.steps]
    _state.reset()
    return steps


def summary(steps: List[dict]) -> str:
    """'hosts 41.2 s, osv 8.0 s, nvd 3.1 s' for the log line."""
    return ", ".join(f"{s['key']} {s['seconds'] if s['seconds'] is not None else '?'} s" for s in steps)

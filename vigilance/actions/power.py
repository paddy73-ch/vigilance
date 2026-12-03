"""Start and shut down a stopped container for an update ("Vorschläge umsetzen" / "Vollständiges Upgrade"
on a stopped container): start, apply the updates, scan it, shut it down again. A container that is only
started now and then (e.g. on a schedule) stays up to date that way.

Through the Proxmox API; needs the right VM.PowerMgmt.
"""
import logging
import re
from typing import Optional, Tuple

from vigilance.database.models import Inventory, ProxmoxNode
from vigilance.discovery.proxmox import ProxmoxClient

logger = logging.getLogger(__name__)

SHUTDOWN_TIMEOUT = 120  # seconds Proxmox waits for a clean shutdown before it stops the container


def _reason(exc: Exception) -> str:
    if getattr(exc, "status", None) == 403:
        return "dem Proxmox-Token fehlt das Recht VM.PowerMgmt"
    text = str(getattr(exc, "message", "") or exc)
    m = re.search(r'"(?:errors|message)"\s*:\s*\{?"?([^"}]+)', text)
    return (m.group(1) if m else text)[:300]


async def _status(client: ProxmoxClient, node: str, vmid: int) -> str:
    res = await client._request("GET", f"/api2/json/nodes/{node}/lxc/{vmid}/status/current")
    return (res.get("data") or {}).get("status") or ""


async def start(node: ProxmoxNode, inv: Inventory) -> Tuple[bool, Optional[str]]:
    """Start the container and wait for Proxmox to report it running."""
    from vigilance.actions.snapshots import _wait
    try:
        async with ProxmoxClient(node) as client:
            if await _status(client, node.name, inv.vmid) == "running":
                return True, None
            res = await client._request("POST", f"/api2/json/nodes/{node.name}/lxc/{inv.vmid}/status/start")
            ok, status = await _wait(client, node.name, res.get("data") or "", 120)
            if not ok:
                return False, status or "Start fehlgeschlagen"
            return (await _status(client, node.name, inv.vmid) == "running"), None
    except Exception as exc:
        logger.warning("Start of %s failed: %s", inv.name, exc)
        return False, _reason(exc)


async def shutdown(node: ProxmoxNode, inv: Inventory) -> Tuple[bool, Optional[str]]:
    """Shut the container down cleanly; Proxmox stops it after SHUTDOWN_TIMEOUT (forceStop)."""
    from vigilance.actions.snapshots import _wait
    try:
        async with ProxmoxClient(node) as client:
            res = await client._request("POST", f"/api2/json/nodes/{node.name}/lxc/{inv.vmid}/status/shutdown",
                                        data={"timeout": str(SHUTDOWN_TIMEOUT), "forceStop": "1"})
            ok, status = await _wait(client, node.name, res.get("data") or "", SHUTDOWN_TIMEOUT + 60)
            return (True, None) if ok else (False, status or "Herunterfahren fehlgeschlagen")
    except Exception as exc:
        logger.warning("Shutdown of %s failed: %s", inv.name, exc)
        return False, _reason(exc)

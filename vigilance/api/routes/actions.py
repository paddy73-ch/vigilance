"""Remediation actions: preview (simulation) and execution of apt on LXC containers."""

import json
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vigilance.actions import runner
from vigilance.api.deps import get_current_user_optional, get_db, require_write_access
from vigilance.core.security import User
from vigilance.database import crud
from vigilance.database.models import ActionRun, Inventory

router = APIRouter()


class ActionRequest(BaseModel):
    kind: Literal["suggested", "full_upgrade", "pkg_upgrade", "kernel_cleanup", "ssh_off", "ssh_on", "ssh_harden", "ssh_unharden",
                  "autoupdates_on", "autoupdates_off"]
    host_ids: Optional[List[int]] = Field(None, description="Leer = alle laufenden LXC-Container")
    # Required to change the Proxmox host; the host is only accepted as the sole target
    confirm_host: bool = False
    # Only for "pkg_upgrade": the packages to upgrade (updates without a finding, picked on the host page)
    packages: Optional[List[str]] = Field(None, max_length=200)
    # Snapshot of each container / VM right before its commands run (not possible for the Proxmox host)
    snapshot: bool = True
    # hosts to change without a snapshot although "snapshot" is on (Proxmox cannot snapshot them)
    no_snapshot_ids: List[int] = Field(default_factory=list)


async def _targets(db: AsyncSession, host_ids: Optional[List[int]]) -> List[Inventory]:
    stmt = select(Inventory).order_by(Inventory.vmid)
    if host_ids:
        stmt = stmt.where(Inventory.id.in_(host_ids))
    else:
        # "all": running containers and the VMs from config.yaml; never the Proxmox host
        from vigilance.config import configured_vm_ids
        vms = configured_vm_ids()
        stmt = stmt.where(Inventory.status == "running", or_(
            Inventory.type == "lxc", and_(Inventory.type == "qemu", Inventory.vmid.in_(vms or {-1}))))
    invs = list((await db.execute(stmt)).scalars().all())
    if host_ids and len(invs) != len(set(host_ids)):
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    if any(i.type == "node" for i in invs) and len(invs) > 1:
        raise HTTPException(status_code=400, detail="Der Proxmox-Host kann nur einzeln ausgewählt werden.")
    return invs


def _packages(body: ActionRequest) -> Optional[List[str]]:
    if body.kind != "pkg_upgrade":
        return None
    if not body.packages or not body.host_ids or len(body.host_ids) != 1:
        raise HTTPException(status_code=400, detail="Pakete aktualisieren: ein Host und mindestens ein Paket nötig.")
    return body.packages


@router.get("/actions/available")
async def available(host_id: Optional[int] = Query(None), db: AsyncSession = Depends(get_db),
                    _: Optional[User] = Depends(get_current_user_optional)):
    """Which hosts have suggestions to apply, so the UI can disable the buttons. Read-only."""
    invs = await _targets(db, [host_id] if host_id else None)
    if not host_id:  # stopped containers too: Vigilance starts them for the update (overview button)
        stopped = (await db.execute(select(Inventory).where(
            Inventory.type == "lxc", Inventory.status != "running").order_by(Inventory.vmid))).scalars().all()
        invs = invs + [i for i in stopped if i not in invs]
    return {"suggested": await runner.hosts_with_suggestions(db, invs)}


async def _undo_info(db: AsyncSession, runs: List[ActionRun]) -> dict:
    """Per run id: (undo_kind, undone_by). A finished run of an undoable kind can be undone while it is the
    newest successful run of its pair (ssh_off/ssh_on, ssh_harden/ssh_unharden) on its host; after that the
    later run decides the state. ``undone_by`` is the id of the later run that reversed it, if any."""
    hosts = {r.inventory_id for r in runs if r.kind in runner.UNDO and r.status == "ok" and r.inventory_id}
    if not hosts:
        return {}
    later = (await db.execute(select(ActionRun).where(
        ActionRun.inventory_id.in_(hosts), ActionRun.status == "ok", ActionRun.kind.in_(list(runner.UNDO)))
        .order_by(ActionRun.id))).scalars().all()
    out = {}
    for r in runs:
        if r.kind not in runner.UNDO or r.status != "ok" or not r.inventory_id:
            continue
        family = {r.kind, runner.UNDO[r.kind]}
        nxt = next((x for x in later if x.inventory_id == r.inventory_id and x.id > r.id and x.kind in family), None)
        if nxt is None:
            out[r.id] = (runner.UNDO[r.kind], None)
        elif nxt.kind == runner.UNDO[r.kind]:
            out[r.id] = (None, nxt.id)
    return out


def _run_dict(r: ActionRun, with_output: bool = True, undo: tuple = (None, None)) -> dict:
    iso = lambda d: d.isoformat() + "Z" if d else None  # noqa: E731
    out = {
        "id": r.id, "batch_id": r.batch_id, "host_id": r.inventory_id, "host": r.host_name, "kind": r.kind,
        "status": r.status, "commands": json.loads(r.commands or "[]"), "skipped": json.loads(r.skipped or "[]"),
        "exit_code": r.exit_code, "created_by": r.created_by, "created_at": iso(r.created_at),
        "snapshot": r.snapshot, "snapshot_requested": bool(r.snapshot_requested),
        "started_at": iso(r.started_at), "finished_at": iso(r.finished_at),
        "undo_kind": undo[0], "undone_by": undo[1],
    }
    if with_output:
        out["output"] = r.output
    return out


@router.post("/actions/preview")
async def preview(body: ActionRequest, db: AsyncSession = Depends(get_db), _: User = Depends(require_write_access)):
    """What would run, what is skipped, and what apt would change (simulation, changes nothing)."""
    from vigilance.actions import snapshots
    return {"kind": body.kind, "busy": runner.is_busy(), "parallel": runner.PARALLEL,
            "backup_storage": (await crud.get_setting(db, snapshots.BACKUP_KEY)) or None,
            "hosts": await runner.preview(db, await _targets(db, body.host_ids), body.kind, _packages(body))}


@router.post("/actions")
async def execute(body: ActionRequest, db: AsyncSession = Depends(get_db), user: User = Depends(require_write_access)):
    targets = await _targets(db, body.host_ids)
    if any(i.type == "node" for i in targets) and not body.confirm_host:
        raise HTTPException(status_code=400, detail="Für den Proxmox-Host ist eine ausdrückliche Bestätigung nötig.")
    try:
        batch_id = await runner.start_batch(db, targets, body.kind, user.username, snapshot=body.snapshot,
                                           no_snapshot=set(body.no_snapshot_ids), packages=_packages(body))
    except runner.ActionBusy:
        raise HTTPException(status_code=409, detail="Es läuft bereits eine Aktion. Bitte warten, bis sie fertig ist.")
    return {"batch_id": batch_id}


@router.get("/actions")
async def list_runs(batch_id: Optional[str] = Query(None), limit: int = Query(50, ge=1, le=500),
                    db: AsyncSession = Depends(get_db), _: Optional[User] = Depends(get_current_user_optional)):
    stmt = select(ActionRun).order_by(ActionRun.id.desc()).limit(limit)
    if batch_id:
        stmt = select(ActionRun).where(ActionRun.batch_id == batch_id).order_by(ActionRun.id)
    runs = (await db.execute(stmt)).scalars().all()
    undo = await _undo_info(db, runs)
    return {"busy": runner.is_busy(),
            "runs": [_run_dict(r, with_output=bool(batch_id), undo=undo.get(r.id, (None, None))) for r in runs]}


@router.get("/actions/{run_id}")
async def get_run(run_id: int, db: AsyncSession = Depends(get_db),
                  _: Optional[User] = Depends(get_current_user_optional)):
    run = await db.get(ActionRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Aktion nicht gefunden")
    return _run_dict(run, undo=(await _undo_info(db, [run])).get(run.id, (None, None)))

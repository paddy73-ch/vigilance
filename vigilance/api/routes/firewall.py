"""Activate firewall suggestions for guests (see vigilance/actions/firewall_apply.py)."""

from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vigilance.actions import firewall_apply as fa
from vigilance.api.deps import get_current_user_optional, get_db, require_write_access
from vigilance.core.security import User
from vigilance.database.models import FirewallChange

router = APIRouter()


def _user(u: Optional[User]) -> Optional[str]:
    return getattr(u, "username", None) or getattr(u, "name", None)


@router.post("/firewall/preview")
async def firewall_preview(body: dict = Body(...), db: AsyncSession = Depends(get_db),
                           _: User = Depends(require_write_access)):
    try:
        return await fa.preview(db, body)
    except (fa.FirewallError, KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/firewall/apply")
async def firewall_apply(body: dict = Body(...), db: AsyncSession = Depends(get_db),
                         user: User = Depends(require_write_access)):
    try:
        change = await fa.apply(db, body, _user(user))
        await db.commit()
        return fa.as_dict(change)
    except (fa.FirewallError, KeyError, ValueError) as exc:
        await db.commit()  # keep the record of a failed/reverted attempt
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/firewall/changes")
async def firewall_changes(db: AsyncSession = Depends(get_db), _: Optional[User] = Depends(get_current_user_optional)):
    rows = (await db.execute(select(FirewallChange).order_by(FirewallChange.id.desc()).limit(200))).scalars().all()
    return {"changes": [fa.as_dict(c) for c in rows]}


async def _change(db: AsyncSession, change_id: int) -> FirewallChange:
    change = await db.get(FirewallChange, change_id)
    if not change:
        raise HTTPException(status_code=404, detail="Änderung nicht gefunden")
    return change


@router.post("/firewall/changes/{change_id}/confirm")
async def firewall_confirm(change_id: int, db: AsyncSession = Depends(get_db), _: User = Depends(require_write_access)):
    try:
        change = await fa.confirm(db, await _change(db, change_id))
    except fa.FirewallError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    await db.commit()
    return fa.as_dict(change)


@router.post("/firewall/changes/{change_id}/revert")
async def firewall_revert(change_id: int, force: bool = False, db: AsyncSession = Depends(get_db),
                          user: User = Depends(require_write_access)):
    change = await _change(db, change_id)
    if change.status not in ("pending", "confirmed"):
        raise HTTPException(status_code=400, detail="Diese Änderung ist schon zurückgenommen")
    try:
        who = _user(user)
        change = await fa.revert(db, change, reason="Von Hand zurückgenommen" + (f" ({who})" if who else ""), force=force)
    except fa.FirewallConflict as exc:
        raise HTTPException(status_code=409, detail={"message": str(exc), "conflicts": exc.details})
    except fa.FirewallError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    await db.commit()
    return fa.as_dict(change)

"""The internet router: settings, last check, check now."""

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from vigilance.api.deps import get_current_user_optional, get_db, require_write_access
from vigilance.core.security import User
from vigilance.database import crud
from vigilance.discovery import router as rt

router = APIRouter()


class RouterConfig(BaseModel):
    enabled: bool = False
    host: str = Field("", max_length=64)
    port: int = Field(22, ge=1, le=65535)
    user: str = Field("", max_length=64)


async def _config(db) -> dict:
    raw = await crud.get_setting(db, rt.CONFIG_KEY)
    try:
        return {**RouterConfig().model_dump(), **(json.loads(raw) if raw else {})}
    except ValueError:
        return RouterConfig().model_dump()


@router.get("/router")
async def get_router(db: AsyncSession = Depends(get_db), _: Optional[User] = Depends(get_current_user_optional)):
    raw = await crud.get_setting(db, rt.STATE_KEY)
    try:
        state = json.loads(raw) if raw else None
    except ValueError:
        state = None
    cfg = await _config(db)
    return {"config": cfg, "state": state, "open": await _open(db, state, cfg)}


async def _open(db, state: Optional[dict], cfg: dict) -> list:
    """Ports reachable from the internet (forwards and the router's own services), with host names."""
    if not state or not state.get("supported"):
        return []
    from sqlalchemy import select
    from vigilance.database.models import Inventory
    names = {ip: n for ip, n in (await db.execute(select(Inventory.ip_address, Inventory.name))).all() if ip}
    return rt.open_from_internet(state, cfg.get("host") or None, names)


@router.put("/router/config")
async def put_router_config(cfg: RouterConfig, db: AsyncSession = Depends(get_db),
                            _: User = Depends(require_write_access)):
    import ipaddress
    if cfg.enabled:
        try:
            ipaddress.ip_address(cfg.host.strip())
        except ValueError:
            raise HTTPException(status_code=400, detail="Router: IP-Adresse angeben")
        if not cfg.user.strip():
            raise HTTPException(status_code=400, detail="Router: Benutzername angeben")
    data = {**cfg.model_dump(), "host": cfg.host.strip(), "user": cfg.user.strip()}
    await crud.set_setting(db, rt.CONFIG_KEY, json.dumps(data), "Router (SSH, nur lesen)")
    await db.commit()
    return {"config": data}


@router.post("/router/check")
async def check_router(db: AsyncSession = Depends(get_db), _: User = Depends(require_write_access)):
    state = await rt.refresh(db)
    if state.get("configured") is False:
        raise HTTPException(status_code=400, detail="Router nicht eingerichtet")
    return {"state": state, "open": await _open(db, state, await _config(db))}

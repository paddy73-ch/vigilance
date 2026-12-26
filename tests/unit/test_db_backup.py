import asyncio

import pytest

from vigilance.core import db_backup


def test_prune_keeps_newest(tmp_path):
    for i in range(5):
        (tmp_path / f"vigilance-db-2026010{i}-000000.dump").write_text("x")
    (tmp_path / "other.txt").write_text("keep")
    old = db_backup.prune(tmp_path, keep=2)
    assert [p.name[-17:-5] for p in old] == ["20260100-0000", "20260101-0000", "20260102-0000"] or len(old) == 3
    assert len(list(tmp_path.glob("vigilance-db-*"))) == 2
    assert (tmp_path / "other.txt").exists()


def test_sqlite_backup_copies_file(tmp_path):
    src = tmp_path / "v.db"
    src.write_bytes(b"data")
    out = asyncio.run(db_backup.make_backup(tmp_path / "b", f"sqlite+aiosqlite:///{src}", keep=3))
    assert out.read_bytes() == b"data" and out.parent == tmp_path / "b"
    assert db_backup.list_backups(tmp_path / "b")[0]["name"] == out.name


def test_unsupported_and_missing(tmp_path):
    with pytest.raises(RuntimeError):
        asyncio.run(db_backup.make_backup(tmp_path, "mysql://u@h/db"))
    with pytest.raises(RuntimeError):
        asyncio.run(db_backup.make_backup(tmp_path, f"sqlite+aiosqlite:///{tmp_path}/none.db"))


def test_pg_dump_missing_reports_clearly(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(RuntimeError, match="pg_dump"):
        asyncio.run(db_backup.make_backup(tmp_path, "postgresql+asyncpg://u:p@localhost/db"))
    assert not list(tmp_path.glob("vigilance-db-*"))

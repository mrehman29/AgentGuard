"""Online backup and restore (#41 AC3)."""

import asyncio
import errno
import gc
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import contextmanager

import pytest

from core import budget_store, storage
from core.config import PROJECT_ROOT
from storage_helpers import (
    USAGE, V2_DUMP, create_ledger, create_v1_database, create_v5_database, drift, dump,
    make_first_v6, query, reserve, use_database,
)


@pytest.fixture
def ledgers(tmp_path):
    """A one-row backup and a different, larger target."""
    return (
        create_ledger(tmp_path / "source.bak", "from-backup", 1),
        create_ledger(tmp_path / "target.db", "live", 101),
    )


def mode(path):
    return path.stat().st_mode & 0o777


@contextmanager
def other_process(code: str, *args):
    """A child that runs code, says ready, then keeps everything open."""
    process = subprocess.Popen(
        [sys.executable, "-c", code + "\nprint('ready', flush=True)\nimport sys; sys.stdin.read()",
         *map(str, args)],
        cwd=PROJECT_ROOT, env=os.environ, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        assert process.stdout.readline().strip() == "ready"
        yield process
    finally:
        process.communicate(timeout=30)


IDLE_CONNECTION = (
    "import sqlite3, sys\n"
    "conn = sqlite3.connect(sys.argv[1])\n"
    "conn.execute('SELECT COUNT(*) FROM usage').fetchall()"
)
IDLE_TRACKER = (
    "import os, sys\n"
    "os.environ['SQLITE_DB_PATH'] = sys.argv[1]\n"
    "from core import budget_store\n"
    "tracker = budget_store.get_tracker()"
)


def test_backup_and_restore_round_trip(tmp_path, monkeypatch):
    origin = tmp_path / "origin.db"
    use_database(monkeypatch, origin)
    tracker = budget_store.get_tracker()
    tracker.set_session_cap("s", 0.04)
    tracker.commit(reserve(tracker, "s", 0.005), USAGE)
    before = tracker.check_budget("s")
    backup = tracker.backup(tmp_path / "origin.bak")
    assert mode(backup) == 0o600
    restored = tmp_path / "restored.db"
    storage.restore_database(backup, restored)
    assert mode(restored) == 0o600 and dump(restored) == dump(origin)
    use_database(monkeypatch, restored)
    assert budget_store.get_tracker().check_budget("s") == before


@pytest.mark.parametrize("opener", [IDLE_CONNECTION, IDLE_TRACKER], ids=["connection", "tracker"])
def test_restore_refuses_while_an_idle_process_has_the_ledger_open(ledgers, opener):
    backup, target = ledgers
    before = dump(target)
    with other_process(opener, target):
        result = subprocess.run(
            [sys.executable, "-m", "core.storage", "restore", str(backup), str(target), "--force"],
            cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 1, result.stdout
        assert "locked by a running process" in result.stderr
        assert dump(target) == before
    assert not target.with_name("target.db.pre-restore.bak").exists()
    storage.restore_database(backup, target, force=True)
    assert dump(target) == dump(backup)


def test_restore_refuses_while_a_tracker_in_this_process_is_alive(ledgers, monkeypatch):
    backup, target = ledgers
    use_database(monkeypatch, target)
    tracker = budget_store.get_tracker()
    with pytest.raises(storage.LedgerInUse):
        storage.restore_database(backup, target, force=True)
    assert tracker.check_budget("live").prompt_tokens == 101


def test_restore_refuses_during_a_transaction(ledgers):
    backup, target = ledgers
    conn = sqlite3.connect(target)
    conn.execute("BEGIN EXCLUSIVE")
    try:
        with pytest.raises(RuntimeError, match="locked by a running process"):
            storage.restore_database(backup, target, force=True)
    finally:
        conn.close()


def test_restore_replaces_the_whole_ledger_after_a_killed_writer(ledgers):
    """A process killed with the ledger open leaves a WAL full of its rows."""
    backup, target = ledgers
    code = IDLE_CONNECTION + (
        "\nconn.execute('PRAGMA wal_autocheckpoint=0')\n"
        "conn.executemany(\"INSERT INTO entries (entry) VALUES (?)\", [('x' * 200,)] * 3000)\n"
        "conn.commit()"
    )
    with other_process(code, target) as process:
        process.kill()
        process.wait(timeout=10)
    assert target.with_name("target.db-wal").stat().st_size > 0
    storage.restore_database(backup, target, force=True)
    assert dump(target) == dump(backup)
    assert query(target, "PRAGMA integrity_check") == [("ok",)]
    pre = target.with_name("target.db.pre-restore.bak")
    assert query(pre, "SELECT COUNT(*) FROM entries") == [(3000,)] and mode(pre) == 0o600


def test_restore_to_a_missing_target_ignores_a_stale_journal(tmp_path):
    backup = create_ledger(tmp_path / "source.bak", "from-backup")
    donor = create_ledger(tmp_path / "donor.db", "stale")
    conn = sqlite3.connect(donor)
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("INSERT INTO entries (entry) VALUES ('stale')")
    conn.commit()
    stale = (tmp_path / "donor.db-wal").read_bytes()
    conn.close()
    target = tmp_path / "gone.db"
    (tmp_path / "gone.db-wal").write_bytes(stale)
    storage.restore_database(backup, target)
    assert dump(target) == dump(backup)


def test_the_ledger_stays_locked_for_the_whole_restore(ledgers, monkeypatch):
    backup, target = ledgers
    real = storage._copy_database
    seen = []

    def probe(source, destination):
        conn = sqlite3.connect(target, timeout=0.05)
        try:
            conn.execute("SELECT COUNT(*) FROM usage").fetchall()
            seen.append("readable")
        except sqlite3.OperationalError:
            seen.append("locked")
        finally:
            conn.close()
        try:
            os.close(storage.acquire_ledger_lock(target, timeout=0.05))
            seen.append("free")
        except storage.LedgerInUse:
            seen.append("refused")
        real(source, destination)

    monkeypatch.setattr(storage, "_copy_database", probe)
    storage.restore_database(backup, target, force=True)
    # The private copy of the backup is made and checked first, with the ledger in
    # use as before; then the pre-restore copy and the restore itself.
    assert seen == ["readable", "free"] + ["locked", "refused"] * 2


@pytest.mark.parametrize("failing", [1, 2, 3], ids=["staging", "pre-restore", "install"])
def test_a_restore_that_fails_leaves_the_old_ledger(ledgers, monkeypatch, failing):
    backup, target = ledgers
    before = dump(target)
    real = storage._copy_database
    copies = []

    def fail_on_restore(source, destination):
        copies.append(1)
        if len(copies) == failing:
            raise OSError("disk full")
        real(source, destination)

    monkeypatch.setattr(storage, "_copy_database", fail_on_restore)
    with pytest.raises(OSError, match="disk full"):
        storage.restore_database(backup, target, force=True)
    assert dump(target) == before and len(copies) == failing
    assert leftovers(target) == []


# --- What was verified is what is installed (#92) ---


def leftovers(target):
    """Staging files, and their journals, of restores to target."""
    return sorted(target.parent.glob(f"{target.name}.tmp.*"))


def drifted(path):
    """A ledger that restore refuses: its totals are not those of its rows."""
    create_ledger(path, "swapped", 7)
    conn = sqlite3.connect(path)
    conn.execute("UPDATE usage_totals SET cost_nano = cost_nano + 1")
    conn.commit()
    conn.close()
    assert drift(path) != []
    return path


@pytest.mark.parametrize("kind", ["new", "existing", "unreadable"])
def test_a_backup_swapped_after_the_check_is_not_installed(tmp_path, monkeypatch, kind):
    backup = create_ledger(tmp_path / "source.bak", "from-backup", 3)
    verified = dump(backup)
    swapped = drifted(tmp_path / "swapped.db")
    target = tmp_path / "target.db"
    if kind == "existing":
        create_ledger(target, "live", 101)
    elif kind == "unreadable":
        target.write_text("not a database " * 100)
    real, modes = storage._verify_backup, []

    def verify_then_swap(*args):
        modes.extend(mode(p) for p in leftovers(target))
        real(*args)
        os.replace(swapped, backup)

    monkeypatch.setattr(storage, "_verify_backup", verify_then_swap)
    old_umask = os.umask(0o022)
    try:
        storage.restore_database(backup, target, force=True)
    finally:
        os.umask(old_umask)
    assert dump(target) == verified and drift(target) == []
    assert mode(target) == 0o600 and target.stat().st_nlink == 1
    assert modes and set(modes) == {0o600}
    assert leftovers(target) == []


def test_a_backup_replaced_while_it_is_copied_is_not_mixed_in(tmp_path, monkeypatch):
    backup = create_ledger(tmp_path / "source.bak", "from-backup", 3)
    expected = dump(backup)
    swapped = drifted(tmp_path / "swapped.db")
    real, copies = storage._copy_database, []

    def swap_then_copy(source, destination):
        if not copies:
            os.replace(swapped, backup)
        copies.append(None)
        real(source, destination)

    monkeypatch.setattr(storage, "_copy_database", swap_then_copy)
    target = tmp_path / "target.db"
    storage.restore_database(backup, target)
    assert dump(target) == expected and drift(target) == []
    assert len(copies) == 1  # a new ledger is not copied twice


@pytest.mark.parametrize("exists", [True, False], ids=["existing", "new"])
def test_a_locked_backup_is_refused_in_time(ledgers, tmp_path, monkeypatch, exists):
    """SQLite's backup API asks again for ever, whatever the connection's timeout."""
    backup, target = ledgers
    if not exists:
        target = tmp_path / "new.db"
    before = dump(target) if exists else None
    monkeypatch.setattr(storage, "BACKUP_LOCK_WAIT_SEC", 0.2)
    holder = sqlite3.connect(backup, isolation_level=None)
    holder.execute("PRAGMA journal_mode=DELETE")  # with a WAL, readers are let in
    holder.execute("BEGIN EXCLUSIVE")
    found = []

    def restore():
        try:
            storage.restore_database(backup, target, force=True)
        except Exception as exc:
            found.append(exc)

    thread = threading.Thread(target=restore)
    thread.start()
    thread.join(20)
    waiting = thread.is_alive()
    holder.execute("ROLLBACK")
    holder.close()
    thread.join(60)
    assert not waiting, "still asking for the lock"
    [error] = found
    assert isinstance(error, storage.LedgerInUse) and str(backup) in str(error)
    assert (dump(target) == before) if exists else not target.exists()
    assert leftovers(target) == []


@pytest.mark.parametrize("damage", ["garbage", "empty", "corrupted"])
def test_a_damaged_backup_is_refused_and_leaves_nothing(tmp_path, damage):
    backup = tmp_path / "damaged.bak"
    if damage == "garbage":
        backup.write_text("not a database " * 1000)
    elif damage == "empty":
        backup.touch()
    else:
        create_ledger(backup, "s", 5000)
        with backup.open("r+b") as file:
            file.seek(backup.stat().st_size // 2)
            file.write(b"\xff" * 8192)
    target = create_ledger(tmp_path / "target.db", "live", 5)
    before = dump(target)
    with pytest.raises((ValueError, sqlite3.DatabaseError)):
        storage.restore_database(backup, target, force=True)
    assert dump(target) == before and leftovers(target) == []
    with pytest.raises((ValueError, sqlite3.DatabaseError)):
        storage.restore_database(backup, tmp_path / "new.db")
    assert list(tmp_path.glob("new.db*")) == []


STALLED_RESTORE = """
import sys, time
from core import storage

def stall(*args):
    print("ready", flush=True)  # copied, not yet verified
    time.sleep(120)

storage._verify_backup = stall
storage.restore_database(sys.argv[1], sys.argv[2], force=True)
"""


def test_a_restore_killed_while_staging_can_be_run_again(ledgers):
    backup, target = ledgers
    before = dump(target)
    process = subprocess.Popen(
        [sys.executable, "-c", STALLED_RESTORE, str(backup), str(target)],
        cwd=PROJECT_ROOT, env=os.environ, stdout=subprocess.PIPE, text=True,
    )
    try:
        assert process.stdout.readline().strip() == "ready"
    finally:
        process.kill()
        process.communicate(timeout=30)
    left = leftovers(target)
    assert left and {mode(p) for p in left} == {0o600}
    assert dump(target) == before
    storage.restore_database(backup, target, force=True)
    assert dump(target) == dump(backup)
    assert leftovers(target) == left  # another restore might be using it


def test_a_new_ledger_is_restored_without_hard_links(tmp_path, monkeypatch):
    backup = create_ledger(tmp_path / "source.bak", "from-backup", 3)

    def refuse(source, destination):
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(storage.os, "link", refuse)
    target = tmp_path / "target.db"
    storage.restore_database(backup, target)
    assert dump(target) == dump(backup) and mode(target) == 0o600
    assert leftovers(target) == []

    # A target that appears meanwhile is still refused, not replaced.
    late = tmp_path / "late.db"

    def appear(source, destination):
        late.write_text("someone else's")
        raise OSError(errno.ENOTSUP, "Operation not supported")

    monkeypatch.setattr(storage.os, "link", appear)
    with pytest.raises(FileExistsError):
        storage.restore_database(backup, late)
    assert late.read_text() == "someone else's" and leftovers(late) == []


def test_restore_needs_force_and_never_overwrites_the_pre_restore_copy(ledgers):
    backup, target = ledgers
    before = dump(target)
    with pytest.raises(FileExistsError, match="Use --force"):
        storage.restore_database(backup, target)
    storage.restore_database(backup, target, force=True)
    pre = target.with_name("target.db.pre-restore.bak")
    assert dump(pre) == before and mode(pre) == 0o600 and mode(target) == 0o600
    with pytest.raises(FileExistsError, match="Pre-restore backup already exists"):
        storage.restore_database(backup, target, force=True)
    assert dump(pre) == before


def test_restore_over_a_file_that_is_not_a_database(tmp_path):
    backup = create_ledger(tmp_path / "source.bak", "from-backup")
    target = tmp_path / "broken.db"
    target.write_text("not a database " * 100)
    storage.restore_database(backup, target, force=True)
    assert dump(target) == dump(backup)
    pre = tmp_path / "broken.db.pre-restore.bak"
    assert pre.read_text().startswith("not a database") and mode(pre) == 0o600


@pytest.mark.parametrize("version", [0, 1, 2, 3])
def test_restore_accepts_versions_0_to_3(tmp_path, version):
    if version == 3:
        backup = create_ledger(tmp_path / "v.bak", "s")
    elif version == 2:
        backup = create_v1_database(tmp_path / "v.bak", V2_DUMP)
    else:
        backup = create_v1_database(tmp_path / "v.bak")
        conn = sqlite3.connect(backup)
        conn.execute(f"PRAGMA user_version = {version}")
        conn.close()
    storage.restore_database(backup, tmp_path / "target.db")
    assert dump(tmp_path / "target.db") == dump(backup)


@pytest.mark.parametrize(
    "sql,message",
    [
        ("DROP TABLE session_caps", "missing required table"),
        # The usage triggers read the column, so a backup without it has none.
        (
            "DROP TRIGGER usage_totals_insert; DROP TRIGGER usage_totals_update;"
            " DROP TRIGGER usage_totals_delete; ALTER TABLE usage DROP COLUMN thoughts_tokens",
            "missing columns: thoughts_tokens",
        ),
        ("ALTER TABLE reservations DROP COLUMN usd_to_gbp", "missing columns: usd_to_gbp"),
        ("PRAGMA user_version = 9", "Unsupported backup schema version"),
        ("DROP TABLE model_blocks", "missing required table: model_blocks"),
        ("ALTER TABLE reservations DROP COLUMN measured_nano", "missing columns: measured_nano"),
    ],
)
def test_restore_rejects_an_unusable_backup(ledgers, sql, message):
    backup, target = ledgers
    conn = sqlite3.connect(backup)
    conn.executescript(sql)
    conn.close()
    before = dump(target)
    with pytest.raises(ValueError, match=message):
        storage.restore_database(backup, target, force=True)
    assert dump(target) == before


@pytest.mark.parametrize("operation", ["upgrade", "backup", "restore-new", "restore-over", "restore-broken"])
def test_copies_are_private_while_being_written(tmp_path, monkeypatch, operation):
    real_copy, real_copyfile = storage._copy_database, storage.shutil.copyfile
    modes = []

    def observe(source, destination):
        modes.extend(mode(p) for p in tmp_path.glob("*.tmp.*") if not p.name.endswith("-journal"))
        real_copy(source, destination)

    def observe_file(source, destination):
        modes.append(mode(destination))
        return real_copyfile(source, destination)

    monkeypatch.setattr(storage, "_copy_database", observe)
    monkeypatch.setattr(storage.shutil, "copyfile", observe_file)
    old_umask = os.umask(0o022)
    try:
        backup = create_ledger(tmp_path / "source.bak", "s")
        target = tmp_path / "target.db"
        if operation == "upgrade":
            create_v1_database(target)
            conn = sqlite3.connect(target)
            storage.migrate_database(conn)
            conn.close()
        elif operation == "backup":
            storage.backup_database(backup, target)
        else:
            if operation == "restore-over":
                create_ledger(target, "live")
            elif operation == "restore-broken":
                target.write_text("not a database " * 100)
            storage.restore_database(backup, target, force=True)
    finally:
        os.umask(old_umask)
    assert modes and set(modes) == {0o600}
    assert list(tmp_path.glob("*.tmp.*")) == []


def test_backup_refuses_to_damage_a_ledger(ledgers, monkeypatch):
    backup, target = ledgers
    for dest in (target, target.with_name("target.db-wal")):
        with pytest.raises(ValueError):
            storage.backup_database(target, dest)
    use_database(monkeypatch, target)
    tracker = budget_store.get_tracker()
    with pytest.raises(storage.LedgerInUse):
        storage.backup_database(backup, target)
    assert tracker.check_budget("live").prompt_tokens == 101


def test_backup_overwrites_an_old_backup_completely(ledgers):
    backup, target = ledgers
    storage.backup_database(target, backup)
    assert dump(backup) == dump(target)


def test_command_line_backup_and_restore(tmp_path):
    source = create_ledger(tmp_path / "src.db", "s")
    for command in (
        ["backup", str(source), str(tmp_path / "copy.bak")],
        ["restore", str(tmp_path / "copy.bak"), str(tmp_path / "restored.db")],
    ):
        result = subprocess.run(
            [sys.executable, "-m", "core.storage", *command],
            cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 0, result.stderr
    assert dump(tmp_path / "restored.db") == dump(source)


async def test_async_backup(tmp_path, monkeypatch):
    use_database(monkeypatch, tmp_path / "async.db")
    async with asyncio.timeout(10):
        copy = await budget_store.get_tracker().abackup(tmp_path / "async.bak")
    assert mode(copy) == 0o600


# --- Schema v6: maintained usage totals (#59) ---


def v6_ledger(tmp_path, monkeypatch):
    """A ledger with totals left without rows: a prune of old rows, then a reset."""
    path = tmp_path / "ledger.db"
    use_database(monkeypatch, path)
    tracker = budget_store.get_tracker()
    for session in ("k:a", "k:b", "solo"):
        held = reserve(tracker, session, 0.01)
        tracker.commit(held, USAGE)
    conn = sqlite3.connect(path)
    conn.executemany(
        "INSERT INTO usage (session_id, client_id, prompt_tokens, candidates_tokens,"
        " thoughts_tokens, cost_nano, created_at) VALUES (?, 'k', 1, 1, 1, ?, ?)",
        [(f"k:old{n % 3}", 1000 + n, time.time() - 40 * 86400) for n in range(12)],
    )
    conn.commit()
    conn.close()
    tracker.apply_retention(30)  # deletes the totals it empties
    assert query(path, "SELECT COUNT(*) FROM usage_totals WHERE rows = 0") == [(0,)]
    tracker.reset_client("k")
    assert query(path, "SELECT COUNT(*) FROM usage_totals WHERE rows = 0") != [(0,)]
    return tracker, path


def test_a_v6_backup_restores_with_exact_totals(tmp_path, monkeypatch):
    tracker, _ = v6_ledger(tmp_path, monkeypatch)
    backup = tracker.backup(tmp_path / "copy.bak")
    target = tmp_path / "restored.db"
    storage.restore_database(backup, target)
    assert drift(target) == [] and dump(target) == dump(backup)


def test_restore_refuses_a_backup_whose_totals_disagree(tmp_path, monkeypatch):
    tracker, path = v6_ledger(tmp_path, monkeypatch)
    backup = tracker.backup(tmp_path / "copy.bak")
    conn = sqlite3.connect(backup)
    conn.execute(
        "UPDATE usage_totals SET cost_nano = cost_nano + 1 WHERE (scope, target, day) ="
        " (SELECT scope, target, day FROM usage_totals WHERE scope = 'global' LIMIT 1)"
    )
    conn.commit()
    conn.close()
    budget_store._tracker = None
    del tracker
    gc.collect()  # lets go of the ledger's lock
    target = tmp_path / "target.db"
    shutil.copyfile(path, target)
    before = dump(target)
    with pytest.raises(ValueError) as refused:
        storage.restore_database(backup, target, force=True)
    recovery = (
        "Restore an older backup, or repair a copy of this one and restore the copy: copy the"
        " file to COPY, then run python -m core.storage check-totals --repair --db COPY, which"
        " adds the totals up again from the usage rows. It leaves a lock file, COPY.lock, which"
        " can be deleted after the restore."
    )
    assert str(refused.value) == (
        f"Backup {backup}: its usage totals disagree with its usage rows (1 keys differ),"
        f" so it was edited or damaged. {recovery}"
    )
    assert dump(target) == before
    assert not target.with_name("target.db.pre-restore.bak").exists()
    # Its guard altered too, and one of the triggers already gone.
    altered = tmp_path / "altered.bak"
    shutil.copyfile(backup, altered)
    conn = sqlite3.connect(altered)
    conn.execute("DROP TRIGGER usage_totals_delete")
    conn.execute("DROP TRIGGER usage_no_replace")
    conn.execute(
        storage._USAGE_TRIGGERS["usage_no_replace"].replace("cannot be replaced", "may not")
    )
    conn.commit()
    conn.close()
    with pytest.raises(ValueError) as refused:
        storage.restore_database(altered, target, force=True)
    assert str(refused.value) == (
        f"Backup {altered}: its trigger usage_no_replace was altered, so its usage totals"
        f" cannot be trusted. {recovery}"
    )
    assert dump(target) == before
    # The recovery the message gives, as written, and repeated.
    command = recovery.split("then run python ")[1].split(", which")[0].split()
    for damaged in (backup, altered):
        copy = tmp_path / f"{damaged.stem}-fixed.bak"
        shutil.copyfile(damaged, copy)
        for output in ("Repaired:", "Usage totals are exact."):
            result = subprocess.run(
                [sys.executable, *(str(copy) if word == "COPY" else word for word in command)],
                cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=30,
            )
            assert result.returncode == 0 and output in result.stdout, result.stderr
        copy.with_name(copy.name + ".lock").unlink()
        fixed = copy.with_suffix(".db")
        storage.restore_database(copy, fixed)
        assert drift(fixed) == []
        assert dict(query(fixed, "SELECT name, sql FROM sqlite_master WHERE type ="
                                 " 'trigger' AND tbl_name = 'usage'")
                    ) == storage._USAGE_TRIGGERS
        assert query(fixed, "SELECT * FROM usage") == query(damaged, "SELECT * FROM usage")


def test_a_first_v6_backup_restores_and_the_next_start_adds_the_guard(tmp_path, monkeypatch):
    tracker, _ = v6_ledger(tmp_path, monkeypatch)
    backup = make_first_v6(tracker.backup(tmp_path / "copy.bak"))
    target = tmp_path / "restored.db"
    storage.restore_database(backup, target)
    assert dump(target) == dump(backup)
    use_database(monkeypatch, target)
    budget_store.get_tracker()
    names = {name for (name,) in query(target, "SELECT name FROM sqlite_master")}
    assert "usage_no_rekey" in names and not names & set(storage._DROPPED_INDEXES)
    assert drift(target) == []


def test_a_v5_backup_restores_and_the_next_start_builds_totals(tmp_path, monkeypatch):
    backup = create_v5_database(tmp_path / "v5.bak")
    target = tmp_path / "ledger.db"
    storage.restore_database(backup, target)
    assert query(target, "PRAGMA user_version") == [(5,)]
    use_database(monkeypatch, target)
    budget_store.get_tracker()
    assert query(target, "PRAGMA user_version") == [(storage.CURRENT_SCHEMA_VERSION,)]
    assert drift(target) == [] and (tmp_path / "ledger.db.v5.bak").exists()

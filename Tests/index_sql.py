"""Exercise the exact SQLite queries from SCIndex on a disposable database."""
import argparse
import pathlib
import re
import sqlite3
import tempfile
import time

def sql(marker):
    matches = [s for s in statements if marker in s]
    assert len(matches) == 1, marker
    return matches[0]

def exercise(db, count):
    db.executescript(sql("CREATE TABLE IF NOT EXISTS files "))
    db.execute(sql("ADD COLUMN device"))
    db.execute(sql("ADD COLUMN inode"))
    put = sql("INSERT INTO files(")
    with db:
        db.executemany(put, ((f"/温度/f{i:08}", i, i * 2, 100, "old", 7, i)
                             for i in range(count)))
        db.execute(put, ("/温度2/alias", 1, 2, 100, "old", 7, 1))
    total = count * (count - 1) // 2
    summary = sql("SELECT count(*),coalesce")
    assert db.execute(summary).fetchone() == (count, total, total * 2)
    page = sql("SELECT path,bytes")
    assert len(db.execute(page, ("", 0)).fetchall()) == min(200, count + 1)
    assert db.execute(page, ("alias", 0)).fetchone()[1] == 1
    remove = sql("DELETE FROM files WHERE path=")
    db.execute(remove, ("/温度", "/温度/", "/温度0"))
    assert db.execute(summary).fetchone() == (1, 1, 2)
    db.rollback()
    assert db.execute(summary).fetchone() == (count, total, total * 2)
    with db:
        db.execute(put, ("/温度/f00000000", 12, 12, 123, "new", 7, 0))
    assert db.execute(summary).fetchone() == (count, total + 12, total * 2 + 12)

    db.execute("CREATE TABLE baseline(value TEXT NOT NULL)")
    db.execute("INSERT INTO baseline VALUES('old')")
    db.commit()
    db.executescript(sql("PRAGMA secure_delete=ON"))
    assert db.execute(summary).fetchone() == (0, 0, 0)
    assert db.execute("SELECT count(*) FROM baseline").fetchone() == (0,)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=1000)
    rows = parser.parse_args().rows
    assert rows >= 2
    source = pathlib.Path(__file__).resolve().parents[1] / "Sources/Analysis/SCIndex.m"
    statements = re.findall(r'"([^"\n]+)"', source.read_text())
    start = time.perf_counter()
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "test.db"
        db = sqlite3.connect(path)
        try:
            exercise(db, rows)
            print(f"{rows:,} rows, {path.stat().st_size:,} bytes, {time.perf_counter()-start:.2f}s")
        finally:
            db.close()

"""Run the application's recovery SQL against a temporary database."""
import pathlib
import re
import sqlite3
import tempfile
import uuid

source = pathlib.Path(__file__).resolve().parents[1] / "Sources/Storage/SCStorage.m"
statements = re.findall(r'"([^"\n]+)"', source.read_text())


def statement(prefix):
    matches = [s for s in statements if s.startswith(prefix)]
    assert len(matches) == 1, prefix
    return matches[0]


create = statement("CREATE TABLE IF NOT EXISTS items(")
write = statement("INSERT OR REPLACE INTO items ")
lookup = statement("SELECT source,batch,time FROM items ")
with tempfile.TemporaryDirectory() as root:
    database = pathlib.Path(root) / "Recovery.sqlite"
    db = sqlite3.connect(database)
    batch = str(uuid.uuid4()).upper()
    path = "/.Trash/文件 1"
    original = "/Downloads/文件 1"
    identity = "1:2:3:4:5:6"
    with db:
        db.execute(create)
        db.execute(write, (path, identity, original, batch, 100.5))
        db.execute(write, (path + "b", "another", original + "b", batch, 101))
    db.close()
    db = sqlite3.connect(database)
    assert db.execute(lookup, (path, identity)).fetchone() == (original, batch, 100.5)
    assert db.execute(lookup, (path + "b", "another")).fetchone()[1] == batch
    assert db.execute(lookup, (path, "different")).fetchone() is None
    assert db.execute(lookup, (path + "b", identity)).fetchone() is None
    new_batch = str(uuid.uuid4()).upper()
    params = (path, "different", "/Music/文件", new_batch, 123.0)
    db.execute(write, params)
    db.rollback()
    assert db.execute(lookup, (path, identity)).fetchone()[1] == batch
    with db:
        db.execute(write, params)
    assert db.execute(lookup, (path, identity)).fetchone() is None
    assert db.execute(lookup, params[:2]).fetchone() == params[2:]
    assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    db.close()
print("Recovery SQL passed")

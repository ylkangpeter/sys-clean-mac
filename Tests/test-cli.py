#!/usr/bin/env python3
"""Native executable integration tests, only private newly-created fixtures."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="build/SysCleanMac.app/Contents/MacOS/SysCleanMac")
    args = parser.parse_args()
    if sys.platform != "darwin" or os.getuid() == 0:
        raise SystemExit("Native CLI tests require non-root macOS.")
    binary = os.path.abspath(args.binary)

    def run(*arguments, code):
        result = subprocess.run([binary, *arguments, "--json"], capture_output=True, timeout=90)
        try:
            payload = json.loads(result.stdout)
        except Exception as error:
            raise AssertionError(f"non-JSON CLI response for {arguments}: {result.stdout!r}, {result.stderr!r}") from error
        require(result.returncode == code, f"wrong exit code for {arguments}: {result.returncode}, {payload}")
        require(payload["schemaVersion"] == 1 and payload["readOnly"] is True, payload)
        require(isinstance(payload["partial"], bool) and isinstance(payload["cancelled"], bool), payload)
        require(payload["partial"] == (code != 0), payload)
        require(payload["status"] in {"complete", "partial", "error", "cancelled"}, payload)
        for row in payload.get("result", {}).get("rows", []):
            require(not {"identity", "metadataScope", "preview", "rule", "id"}.intersection(row), row)
        return payload

    require(run("--help", code=0)["command"] == "help", "help")
    bare_help = subprocess.run([binary, "--help"], capture_output=True, text=True, timeout=10)
    require(bare_help.returncode == 0, f"bare --help exit code: {bare_help.returncode}")
    require("--dry-run" in bare_help.stdout, f"bare --help missing --dry-run: {bare_help.stdout!r}")
    require("trash" in bare_help.stdout, f"bare --help missing trash: {bare_help.stdout!r}")
    require("schemaVersion" not in bare_help.stdout, f"bare --help mixed JSON envelope: {bare_help.stdout!r}")
    require(run("--self-test", code=0)["result"]["passed"], "self-test")
    # Destructive trash commands must reject pipes before inventory/confirmation.
    # No terminal, no confirmation and no actual cleanup; synthetic path only.
    for arguments in (("trash", "empty"), ("trash", "delete", "--file", "/private/tmp/sysclean-nonexistent-fixture"), ("trash", "empty", "--yes")):
        rejected = subprocess.run([binary, *arguments], input=b"", capture_output=True, timeout=10)
        require(rejected.returncode == 2, (arguments, rejected.returncode))

    for invalid in (
        ("--scan",),
        ("--snapshot",),
        ("--duplicates",),
        ("--clean", "--category=cleanup", "--fixed-scope"),
        ("--clean", "--dry-run"),
        ("--scan", "--target=relative"),
        ("--scan", "--target=/synthetic/../other"),
        ("--scan", "--target=/synthetic//other"),
        ("--scan", "--target=/synthetic", "--verify-content"),
        ("--scan", "--category=cleanup"),
        ("--scan", "--category=system", "--fixed-scope", "--target=/synthetic"),
        ("--scan", "--category=development", "--target=/synthetic"),
        ("--duplicates", "--min-mib=-1", "--target=/synthetic"),
        ("--duplicates", "--target=/synthetic", "--target=/other"),
        ("--diff", "relative.json", "other.json"),
        ("--help", "--startup"),
        ("--unknown",),
    ):
        require(run(*invalid, code=2)["error"]["code"] == "invalid_arguments", invalid)

    # Only this test's fresh private directory is modified. No cleanup is
    # attempted on arbitrary paths or Trash. The isolated runner owns fixture
    # lifecycle; on a real Mac the small fixture can be removed manually.
    # Use the actual local macOS temp directory, not a caller's arbitrary
    # TMPDIR which might refer to a personal cloud-synced library.
    root = Path(tempfile.mkdtemp(prefix="sysclean-cli-fixture-", dir="/private/tmp"))
    scope = root / "scope"
    scope.mkdir(mode=0o700)
    (scope / "one").mkdir(mode=0o700)
    (scope / "two").mkdir(mode=0o700)
    a = scope / "one" / "same.dat"
    b = scope / "two" / "same.dat"
    c = scope / "standalone.dat"
    a.write_bytes(b"abcdef")
    b.write_bytes(b"abcdef")
    c.write_bytes(b"1234")
    target = f"--target={scope}"
    report = run("--scan", target, code=0)["result"]
    require(report["metadataOnly"] and report["logicalBytes"] == 16 and report["uniqueFiles"] == 3, report)
    require(report["contentReadBytes"] == 0, report)
    large = run("--scan", "--category=large-files", target, "--min-mib=0", code=0)["result"]
    require(len(large["rows"]) == 3 and large["contentReadBytes"] == 0, large)
    duplicate = run("--duplicates", target, "--min-mib=0", code=0)["result"]
    require(duplicate["metadataOnly"] and duplicate["contentReadBytes"] == 0, duplicate)
    require({row["path"] for row in duplicate["rows"]} == {str(a), str(b)}, duplicate)
    require(not any(row.get("duplicateVerified", False) for row in duplicate["rows"]), duplicate)
    # The synthetic temp root is not an eligible personal-data root, so even
    # explicit verification must not read fixture content through the engine.
    verified = run("--duplicates", target, "--min-mib=0", "--verify-content", code=0)["result"]
    require(verified["metadataOnly"] is False and verified["contentReadBytes"] == 0 and not verified["rows"], verified)
    dry = run("--clean", "--dry-run", "--category=large-files", target, "--min-mib=0", code=0)["result"]
    require(dry["dryRun"] and dry["potentialCandidateCount"] == 0, dry)
    require(a.read_bytes() == b"abcdef" and b.read_bytes() == b"abcdef" and c.read_bytes() == b"1234", "mutation")

    first = root / "first.json"
    second = root / "second.json"
    capture = run("--snapshot", target, code=0)
    require(capture["result"]["snapshot"]["logicalBytes"] == 16, capture)
    first.write_text(json.dumps(capture), encoding="utf-8")
    c.write_bytes(b"12345678")
    second.write_text(json.dumps(run("--snapshot", target, code=0)), encoding="utf-8")
    comparison = run("--diff", str(first), str(second), code=0)["result"]
    require(comparison["comparable"] and comparison["deltaBytes"] == 4, comparison)
    require(comparison["deepBothRecorded"] is True and comparison["deepComparedBranches"] == 2, comparison)
    require(not comparison["deepRows"] and comparison["deepRowsMayOverlap"] is True, comparison)
    # A changed file inside one matched nested folder is attributed to that
    # relative path without double-counting it in the top-level delta.
    third = root / "third.json"
    a.write_bytes(b"abcdef123")
    third.write_text(json.dumps(run("--snapshot", target, code=0)), encoding="utf-8")
    detailed = run("--diff", str(second), str(third), code=0)["result"]
    require(detailed["deltaBytes"] == 3 and detailed["deepComparedBranches"] == 2, detailed)
    require(len(detailed["deepRows"]) == 1 and detailed["deepRows"][0]["name"] == "one/same.dat"
            and detailed["deepRows"][0]["deltaBytes"] == 3, detailed)
    a.write_bytes(b"abcdef")
    # Raw inner snapshot format is also accepted (but is never a cleanup permit).
    raw = root / "raw.scsnap"
    raw.write_text(json.dumps(capture["result"]["snapshot"]), encoding="utf-8")
    require(run("--diff", str(raw), str(second), code=0)["result"]["deltaBytes"] == 4, "raw snapshot")

    sibling = root / "outside"
    sibling.mkdir(mode=0o700)
    secret = sibling / "never-observe.dat"
    secret.write_bytes(b"sibling fixture")
    (scope / "link").symlink_to(sibling, target_is_directory=True)
    partial = run("--scan", target, code=1)
    require(partial["result"]["logicalBytes"] == 20 and partial["result"]["skipped"] > 0, partial)
    require("never-observe.dat" not in json.dumps(partial), partial)
    refused = run("--scan", f"--target={scope / 'link'}", code=1)
    require(refused["result"]["logicalBytes"] == 0 and not refused["result"]["rows"], refused)
    partial_file = root / "partial.json"
    partial_file.write_text(json.dumps(run("--snapshot", target, code=1)), encoding="utf-8")
    require(not run("--diff", str(first), str(partial_file), code=1)["result"].get("comparable", False), "partial compared")
    snapshot_link = root / "snapshot-link.json"
    snapshot_link.symlink_to(first)
    require(run("--diff", str(snapshot_link), str(second), code=1)["error"]["code"] == "snapshot_unreadable", "snapshot symlink")
    fifo = root / "snapshot-fifo.json"
    os.mkfifo(fifo, mode=0o600)
    require(run("--diff", str(fifo), str(second), code=1)["error"]["code"] == "snapshot_unreadable", "snapshot FIFO")
    hardlink = root / "snapshot-hardlink.json"
    os.link(first, hardlink)
    require(run("--diff", str(hardlink), str(second), code=1)["error"]["code"] == "snapshot_unreadable", "snapshot hardlink")
    require(a.read_bytes() == b"abcdef" and b.read_bytes() == b"abcdef" and c.read_bytes() == b"12345678", "fixture mutation")
    print("Native CLI integration passed (isolated synthetic fixture).")


if __name__ == "__main__":
    main()

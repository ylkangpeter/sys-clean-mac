#!/usr/bin/env python3
"""Opt-in 100,000-file *disposable* CI benchmark and network-denied CLI smoke."""
import argparse
import json
import os
import resource
import signal
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
import time

def require(condition, message):
    if not condition:
        raise AssertionError(message)

def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--binary", default="build/SysCleanMac.app/Contents/MacOS/SysCleanMac")
    binary = os.path.abspath(args.parse_args().binary)
    if not (sys.platform == "darwin" and os.uname().machine == "x86_64" and
            os.getuid() != 0 and os.getuid() == os.geteuid() and
            os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            os.environ.get("RUNNER_OS") == "macOS" and
            os.environ.get("RUNNER_ARCH") == "X64" and
            os.environ.get("SYSCLEAN_CI_PERFORMANCE") == "I_ACCEPT_DISPOSABLE_SYNTHETIC_FILES"):
        raise SystemExit("Performance acceptance requires explicitly opted-in disposable GitHub Intel Mac runner.")
    # Force known local temp rather than TMPDIR. Leave the uniquely named
    # synthetic fixture intact; VM teardown owns cleanup, never this program.
    root = Path(tempfile.mkdtemp(prefix="sysclean-performance-ci-", dir="/private/tmp"))
    directories, files_per_directory = 400, 250
    started = time.monotonic()
    created = 0
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    def private_dir(snapshot):
        return (stat.S_ISDIR(snapshot.st_mode) and snapshot.st_uid == os.getuid()
                and stat.S_IMODE(snapshot.st_mode) == 0o700)
    def identity(snapshot):
        return (snapshot.st_dev, snapshot.st_ino, snapshot.st_uid, snapshot.st_mode)
    rootfd = os.open(root, dir_flags)
    try:
        root_stat = os.fstat(rootfd)
        require(private_dir(root_stat) and identity(root_stat) == identity(root.lstat()),
                "Fixture owner, mode or binding rejected")
        for i in range(directories):
            require(identity(root.lstat()) == identity(root_stat), "Fixture binding changed")
            sub = f"batch-{i:04d}"
            os.mkdir(sub, mode=0o700, dir_fd=rootfd)
            subfd = os.open(sub, dir_flags, dir_fd=rootfd)
            try:
                sub_stat = os.fstat(subfd)
                require(private_dir(sub_stat) and sub_stat.st_dev == root_stat.st_dev and
                        identity(sub_stat) == identity(os.stat(sub, dir_fd=rootfd, follow_symlinks=False)),
                        "Synthetic directory owner, mode, volume or binding changed")
                for j in range(files_per_directory):
                    # FD-relative exclusive creation only; no existing objects
                    # opened for write. The hosted VM isolation is still a
                    # precondition (same-UID rename races are not eliminated).
                    name = f"sample-{j:04d}.txt"
                    fd = os.open(name, file_flags, mode=0o600, dir_fd=subfd)
                    try:
                        require(os.write(fd, b"x") == 1, "Synthetic write failed")
                    finally:
                        os.close(fd)
                    created += 1
                require(identity(sub_stat) == identity(os.stat(sub, dir_fd=rootfd, follow_symlinks=False)),
                        "Synthetic directory changed during creation")
            finally:
                os.close(subfd)
            require(time.monotonic() - started < 180,
                    "Fixture creation exceeded 180 seconds; stopping without cleanup")
        require(identity(root.lstat()) == identity(root_stat), "Fixture binding changed")
    finally:
        os.close(rootfd)
    create_seconds = time.monotonic() - started
    require(created == 100_000, "Unexpected fixture size")

    # The sandbox profile blocks network calls. It does not expand filesystem
    # access and is passed only to the app with its explicit synthetic scope.
    sandbox = ["/usr/bin/sandbox-exec", "-p", "(version 1) (allow default) (deny network*)"]
    def run(*parameters, timeout):
        start = time.monotonic()
        result = subprocess.run(sandbox + [binary, *parameters, "--json"], timeout=timeout,
                                capture_output=True, text=True)
        elapsed = time.monotonic() - start
        require(result.returncode == 0, f"Network-denied CLI returned {result.returncode}: {result.stderr[:500]}")
        data = json.loads(result.stdout)
        require(data["schemaVersion"] == 1 and data["readOnly"] is True and
                data["partial"] is False and data["cancelled"] is False,
                "CLI failed to finish within its declared scope")
        return data["result"], elapsed

    smoke, _ = run("--self-test", timeout=30)
    require(smoke["passed"] is True, "Network-denied native self-test failed")
    scan, elapsed = run("--scan", f"--target={root}", timeout=180)
    require(scan["uniqueFiles"] == created and scan["logicalBytes"] == created and
            scan["contentReadBytes"] == 0 and scan["skipped"] == 0,
            "Incorrect or incomplete 100,000-file metadata result")
    require(sum(row.get("bytes", 0) for row in scan["rows"]) == created,
            "Root aggregation does not account for all created bytes")
    # Darwin ru_maxrss is bytes. This is an observed upper bound for the
    # subprocesses (including sandbox wrapper/self-test), not a precise
    # measurement of Catalina or GUI memory, and not a hard 200 MiB claim.
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    # Exercise the same native CLI entry against the same disposable fixture.
    # Send SIGINT only to this new child, never a real app or system process.
    # The full scan establishes that processing normally takes more than
    # enough time to observe cooperative cancellation.
    with subprocess.Popen(sandbox + [binary, "--scan", f"--target={root}", "--json"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        time.sleep(2)
        require(proc.poll() is None, "Cancellation fixture finished before the signal")
        cancellation_started = time.monotonic()
        proc.send_signal(signal.SIGINT)
        try:
            out, err = proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise AssertionError("CLI did not cooperate with cancellation in 15 seconds")
        cancellation_seconds = time.monotonic() - cancellation_started
        require(proc.returncode == 130, f"Cancellation returned {proc.returncode}: {err[:300]}")
        cancelled = json.loads(out)
        require(cancelled["readOnly"] and cancelled["cancelled"] and cancelled["partial"] and
                cancelled["status"] == "cancelled", "Cancellation was advertised as a complete scan")
    print(json.dumps({"fixtureFiles": created, "fixtureDirectories": directories,
                      "fixtureCreationSeconds": round(create_seconds, 2),
                      "networkDeniedScanSeconds": round(elapsed, 2),
                      "childrenPeakRssBytes": rss,
                      "cliCancellationLatencySeconds": round(cancellation_seconds, 3),
                      "metadataOnly": True, "contentReadBytes": 0}, sort_keys=True))
    print("Native network-denied 100,000-file metadata acceptance passed; fixture left for VM teardown.")

if __name__ == "__main__":
    main()

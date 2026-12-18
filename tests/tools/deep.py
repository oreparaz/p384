#!/usr/bin/env python3
"""Build native verifier profiles and replay Go-checked cases across CPUs."""

import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import tempfile


def build(profile):
    name, *options = profile
    directory = dest / name
    binary = directory / "p384_vectors"
    source = "." if name == "baseline" else "p384-fast"
    subprocess.run(["make", "-s", "-C", source, f"BUILD_DIR={directory}",
                    *options, str(binary), str(directory / "p384_unittests"),
                    str(directory / "p384_internal")], check=True)
    subprocess.run([directory / "p384_unittests"], check=True)
    subprocess.run([directory / "p384_internal"], check=True)
    return binary


def replay(task):
    binary, path, count = task
    try:
        subprocess.run([binary, path, str(count)], stdout=subprocess.DEVNULL, check=True)
    except subprocess.CalledProcessError:
        print(f"Failed profile {binary.parent.name}, shard {path.name}", flush=True)
        raise


if __name__ == "__main__":
    os.chdir(Path(__file__).resolve().parents[2])
    jobs = int(os.environ.get("JOBS") or os.cpu_count() or 1)
    profiles = [
        ("baseline",), ("auto",), ("portable", "P384_BACKEND=portable"),
        ("portable32", "P384_BACKEND=portable", "CPPFLAGS=-DP384_FORCE_32BIT"),
        ("loop", "P384_BACKEND=compact", "P384_COMPACT_LOOP=1"),
        *((f"compact{w}", "P384_BACKEND=compact", f"P384_G_WINDOW={w}")
          for w in range(2, 9)),
    ]
    Path("build-ci").mkdir(exist_ok=True)
    dest = Path(tempfile.mkdtemp(prefix="deep.", dir="build-ci")).resolve()
    print(f"Building {len(profiles)} profiles in {dest} with {jobs} workers", flush=True)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        builds = [pool.submit(build, profile) for profile in profiles]
        rows = subprocess.check_output(["go", "run", "tests/tools/differential.go"]).splitlines(True)
        positives = sum(row.split()[1] == b"1" for row in rows)
        if (len(rows), positives) != (13388, 2908):
            raise RuntimeError(f"Unexpected corpus: {len(rows)} rows, {positives} positive")
        binaries = [future.result() for future in builds]
        shards = []
        for i in range(min(jobs, len(rows))):
            path = dest / f"cases-{i}.txt"
            chunk = rows[i::jobs]
            path.write_bytes(b"".join(chunk))
            shards.append((path, len(chunk)))
        tasks = [(binary, path, count) for binary in binaries for path, count in shards]
        for _ in pool.map(replay, tasks):
            pass
    print(f"{positives} positive and {len(rows)-positives} negative cases passed "
          f"on each of {len(binaries)} profiles")

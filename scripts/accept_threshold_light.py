"""Serial protocol 21 acceptance for a development host (macOS or Linux).

Run from the workspace root with python3 -B scripts/accept_threshold_light.py.
No external peers, validator binaries, persistent operator keys or large ceremonies.
The watchdog samples aggregate RSS. It cannot enforce a kernel memory limit.
"""

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "target" / "threshold-light"
BUILD_MIB = 1050
GITHUB_HOSTED_BUILD_MIB = 2048
RUN_MIB = 768
CASE_TIMEOUT = 240
# The vetKD case runs a full 2/3 -> 3/4 reshare, distributed SampleG, a dispute STARK and a
# 150-block expiry ledger with qtn-core in the dev profile: ~3 min on an Apple M-series core and
# well over 240 s on a hosted 2-vCPU runner.
CASE_TIMEOUTS = {"vetkd": 900}
POLL = 0.15
CASES = ("parameters", "sign", "pair", "network", "recovery", "vetkd")
# Use the workspace's incremental test profile on macOS developer hosts.
# Linux CI keeps the original targeted optimization settings for cold builds.
DEFAULT_PROFILE = "test" if sys.platform == "darwin" else "dev"
EXCLUDED = [
    "full distributed ICA / root / vetKD DKG and binding proofs",
    "16-slot distributed inventory, signing proofs and live threshold issuance",
    "live Simplex engines, QMDB proofs and worker-driven order delivery",
    "all-target release test suite",
    "physical multi-host, load and fault-injection acceptance",
]


def source_digest():
    paths = [ROOT / "Cargo.toml", ROOT / "Cargo.lock", Path(__file__).resolve(),
             ROOT / "scripts/verify_lattice_security.py"]
    paths.extend(ROOT.glob("crates/*/Cargo.toml"))
    paths.extend(ROOT.glob("crates/*/**/*.rs"))
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def group_kib(pgid):
    # Never request command lines or environments. Both may carry secrets.
    data = subprocess.check_output(
        ["ps", "-axo", "pgid=,rss="], text=True, timeout=3, env=dict(os.environ, LC_ALL="C")
    )
    rows = [line.split() for line in data.splitlines() if line.strip()]
    if not rows:
        raise RuntimeError("no process accounting data")
    return sum(int(rss) for group, rss in rows if int(group) == pgid)


def terminate_group(proc):
    # The leader might have exited before a child. Include those children.
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGTERM)
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=1)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        # macOS can report EPERM for a group already gone after SIGTERM.
        # Preserve the original failure only after confirming the exit.
        if proc.poll() is None or group_kib(proc.pid):
            raise
    proc.wait()


def restricted_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("QTN_")}
    env.update(
        CARGO_BUILD_JOBS="1", RAYON_NUM_THREADS="1", TOKIO_WORKER_THREADS="1",
        RUST_TEST_THREADS="1", CARGO_PROFILE_DEV_DEBUG="0", CARGO_TERM_COLOR="never",
    )
    if sys.platform == "darwin":
        # Return freed SampleG buffers before allocating the dispute proof's
        # LDE. These settings affect only this launcher's disposable children.
        env.update(MallocSpaceEfficient="1", MallocNanoZone="0")
    return env


def build_limit_mib():
    # A cold Ubuntu build crossed the workstation cap before any test ran.
    # Only GitHub-hosted workers get more room for rustc and the linker.
    if os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted":
        return GITHUB_HOSTED_BUILD_MIB
    return BUILD_MIB


def run_phase(row, cmd, timeout, limit):
    started = time.monotonic()
    row.update(status="running", limit_mib=limit, timeout_seconds=timeout)
    print(f"[{row['name']}] starting with {limit} MiB RSS limit and {timeout}s timeout", flush=True)
    peak = 0
    with tempfile.TemporaryFile() as log, tempfile.TemporaryDirectory(prefix="qtn-light-") as tmp:
        env = restricted_env()
        if row["name"] != "build":
            env.update(TMPDIR=tmp, TEMP=tmp, TMP=tmp)
        proc = subprocess.Popen(
            ["nice", "-n", "15", *cmd], cwd=ROOT, env=env, start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            while proc.poll() is None:
                if time.monotonic() - started >= timeout:
                    raise RuntimeError(f"phase exceeded {timeout}s")
                current = group_kib(proc.pid)
                if current == 0 and proc.poll() is None:
                    # The first sample may be between fork and exec.
                    time.sleep(0.03)
                    current = group_kib(proc.pid)
                    if current == 0 and proc.poll() is None:
                        raise RuntimeError("process accounting unavailable")
                peak = max(peak, current)
                if peak > limit * 1024:
                    raise RuntimeError(f"RSS exceeded {limit} MiB (sampled {math.ceil(peak / 1024)} MiB)")
                time.sleep(POLL)
            if proc.returncode:
                log.seek(max(0, log.tell() - 3200))
                raise RuntimeError(f"exit {proc.returncode}: {log.read().decode(errors='replace')}")
        finally:
            try:
                if proc.poll() is None or proc.returncode:
                    terminate_group(proc)
            finally:
                row.update(
                    elapsed_seconds=round(time.monotonic() - started, 2),
                    peak_sampled_mib=math.ceil(peak / 1024),
                )
        log.seek(0)
        return log.read().decode(errors="replace")


def build_example(row, profile=DEFAULT_PROFILE):
    # The test profile shares artifacts with the bounded Rust regressions.
    # The cold CI build optimizes only the arithmetic hot paths.
    row["profile"] = profile
    command = [
        "cargo", "build", "--locked", "-j", "1", "-p", "qtn-node",
        "--example", "threshold_light", "--message-format=json-render-diagnostics",
    ]
    command += ["--profile", "test"] if profile == "test" else [
        "--config", "profile.dev.incremental=false",
        "--config", "profile.dev.package.qtn-core.codegen-units=256",
        "--config", "profile.dev.package.qtn-node.codegen-units=256",
        "--config", "profile.dev.package.qtn-zk.opt-level=1",
        "--config", "profile.dev.package.qtn-mpc.opt-level=2",
        "--config", "profile.dev.package.fips204.opt-level=2",
        "--config", "profile.dev.package.rand_chacha.opt-level=2",
        # SHAKE/Keccak and the Plonky3 KoalaBear field dominate the vetKD case when unoptimized.
        "--config", "profile.dev.package.tiny-keccak.opt-level=2",
        "--config", "profile.dev.package.keccak.opt-level=2",
        "--config", "profile.dev.package.sha3.opt-level=2",
        "--config", "profile.dev.package.p3-field.opt-level=2",
        "--config", "profile.dev.package.p3-monty-31.opt-level=2",
        "--config", "profile.dev.package.p3-koala-bear.opt-level=2",
        "--config", "profile.dev.package.p3-poseidon2.opt-level=2",
        "--config", "profile.dev.package.p3-dft.opt-level=2",
    ]
    binaries = []
    for line in run_phase(row, command, 1200, build_limit_mib()).splitlines():
        if line.startswith("{"):
            msg = json.loads(line)
            if msg.get("reason") == "compiler-artifact" and msg["target"]["name"] == "threshold_light":
                binaries.append(Path(msg["executable"]))
    if len(binaries) != 1 or not binaries[0].is_file():
        raise RuntimeError("expected exactly one freshly resolved Cargo example")
    return binaries[0]


def case_timeout(name):
    return CASE_TIMEOUTS.get(name, CASE_TIMEOUT)


def run_case(row, binary):
    name = row["name"]
    if name == "parameters":
        result = run_phase(row, [sys.executable, "-B", "scripts/verify_lattice_security.py"],
                           case_timeout(name), RUN_MIB)
        expected = "QTN PARAMETER CHECKS: ALL CHECKS PASSED"
        if not result.rstrip().endswith(expected):
            raise RuntimeError("missing parameter check result")
        return expected
    output = run_phase(row, [str(binary), name], case_timeout(name), RUN_MIB).strip().splitlines()
    if len(output) < 2 or output[-1] != f"QTN-LIGHT-PASS {name}":
        raise RuntimeError(f"missing completion marker for {name}")
    return "\n".join(output[:-1])


def write_report(report):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=OUTPUT, delete=False) as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(f.name, OUTPUT / "report.json")


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def accept(profile=DEFAULT_PROFILE):
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with (OUTPUT / "run.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("light acceptance is already running") from None
        report = dict(scope="protocol-21-light", full_acceptance=False, started_utc=timestamp(),
                      status="running", phases=[], excluded=EXCLUDED)
        write_report(report)
        try:
            if not all(shutil.which(tool) for tool in ["cargo", "nice", "ps"]):
                raise RuntimeError("cargo, nice and ps are required")
            if group_kib(os.getpgrp()) <= 0:
                raise RuntimeError("cannot monitor memory, refusing to start")
            report["source_sha256"] = source_digest()
            for phase in ("build", *CASES):
                row = dict(name=phase, status="running")
                report["phases"].append(row)
                write_report(report)
                if phase == "build":
                    binary = build_example(row, profile)
                else:
                    row["result"] = run_case(row, binary)
                row["status"] = "passed"
                print(f"[{phase}] passed in {row['elapsed_seconds']}s, sampled peak "
                      f"{row['peak_sampled_mib']} MiB. {row.get('result', '')}", flush=True)
            if source_digest() != report["source_sha256"]:
                raise RuntimeError("inputs changed during acceptance")
            report["status"] = "passed"
        except (Exception, KeyboardInterrupt) as exc:
            report["status"] = "failed"
            report["error"] = str(exc) or "interrupted"
            if report["phases"] and report["phases"][-1]["status"] == "running":
                report["phases"][-1]["status"] = "failed"
            raise
        finally:
            report["finished_utc"] = timestamp()
            write_report(report)
        print(f"LIGHT ACCEPTANCE PASSED. Full acceptance deferred. {OUTPUT / 'report.json'}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("dev", "test"), default=DEFAULT_PROFILE,
                        help="select the Cargo profile, keeping all watchdog limits")
    args = parser.parse_args()

    def interrupt(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    try:
        accept(args.profile)
    except (Exception, KeyboardInterrupt) as exc:
        print(f"LIGHT ACCEPTANCE STOPPED. {str(exc) or 'interrupted'}", file=sys.stderr)
        sys.exit(1)

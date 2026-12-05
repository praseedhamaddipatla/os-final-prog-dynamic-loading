#!/usr/bin/env python3
import argparse
import csv
import hashlib
import json
import math
import os
import platform
import shlex
import shutil
import statistics
import subprocess
import sys
from tempfile import mkdtemp
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "benchmarks"
SUITE = Path("build/elf-bench-input")
IMAGE = SUITE / "elfbench.dir"
OUTPUT = Path("build") / SUITE
RESULTS = Path("build/elf-bench-results")
RUNTIME_FILES = ("lib64/ld-linux-x86-64.so.2", "lib/x86_64-linux-gnu/libc.so.6")
CASE_NAMES = ("fork_wait", "fixed_elf", "pie_no_interp", "glibc_pie", "glibc_pie_dlopen")
SAMPLES = 128
WARMUPS = 8


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def make(*args, capture_output=False):
    return run("make", "-s", f"TESTS_DIR={SUITE}", *args, capture_output=capture_output)


def build(dlopen=False):
    cc = os.environ.get("BENCH_CC", "cc")
    (IMAGE / "src").mkdir(parents=True, exist_ok=True)
    (IMAGE / "bin").mkdir(exist_ok=True)
    shutil.copyfile(SOURCE / "init.c", IMAGE / "src/init.c")
    for name in RUNTIME_FILES:
        target = IMAGE / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "dynhello.dir" / name, target)

    common = ("-nostdlib", "-Wl,--build-id=none,-z,noexecstack", "-s")
    run(cc, *common, "-static", "-no-pie", SOURCE / "exit42.S", "-o", IMAGE / "bin/bench-fixed")
    run(cc, *common, "-static-pie", "-fPIE", SOURCE / "exit42.S", "-o", IMAGE / "bin/bench-pie")
    run(cc, "-O2", "-fPIE", "-pie", "-s", SOURCE / "glibc_main.c", "-ldl", "-o", IMAGE / "bin/bench-glibc")
    run(cc, *common, "-shared", "-fPIC", SOURCE / "plugin.c", "-o", IMAGE / "bin/bench-lib.so")

    # check the binary and plugin with the same glibc pair the guest will use
    loader = IMAGE / RUNTIME_FILES[0]
    loader.chmod(0o755)
    hello = IMAGE / "bin/bench-glibc"
    library = IMAGE / "bin/bench-lib.so"
    for extra in ((), (library,)):
        result = subprocess.run((loader, "--library-path", (IMAGE / RUNTIME_FILES[1]).parent, hello, *extra))
        if result.returncode != 42:
            raise ValueError(f"Bundled glibc host smoke check exited {result.returncode}, expected 42")

    run("make", "-s", "-C", "user", "../" + str(IMAGE / "sbin/init"))
    (SUITE / "elfbench.ok").write_text("PASS: ELF launch benchmark\n")
    (SUITE / "elfbench.in").write_text("d" if dlopen else "")
    return cc


def parse(path):
    lines = path.read_text().splitlines()
    if "PASS: ELF launch benchmark" not in lines or any(line.startswith("FAIL,") for line in lines):
        raise ValueError(f"{path} did not finish all workloads")
    names = CASE_NAMES[:-1] if "SKIP,glibc_pie_dlopen" in lines else CASE_NAMES
    samples = {name: {} for name in names}
    for line in lines:
        if not line.startswith("SAMPLE,"):
            continue
        _, name, index, ticks = line.split(",")
        index, ticks = int(index), int(ticks)
        if name not in samples or index in samples[name] or ticks <= 0:
            raise ValueError(f"{path} has an invalid sample: {line}")
        samples[name][index] = ticks
    for name, values in samples.items():
        if set(values) != set(range(SAMPLES)):
            raise ValueError(f"{path} has missing or out-of-range samples for {name}")
    return samples


def summarize(logs):
    boots = [parse(path) for path in logs]
    if any(samples.keys() != boots[0].keys() for samples in boots):
        raise ValueError("Use logs with the same workloads for one summary")
    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / "samples.csv").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(("boot", "workload", "sample", "tsc_ticks"))
        for boot, samples in enumerate(boots, 1):
            for name, values in samples.items():
                writer.writerows((boot, name, i, values[i]) for i in range(SAMPLES))

    rows = ["| Workload | Samples | Median TSC ticks | p95 TSC ticks |",
            "|---|---:|---:|---:|"]
    for name in boots[0]:
        ticks = sorted(value for samples in boots for value in samples[name].values())
        p95 = ticks[math.ceil(0.95 * len(ticks)) - 1]
        rows.append(f"| {name} | {len(ticks)} | {statistics.median(ticks):,.1f} | {p95:,} |")
    summary = ("# ELF process launch benchmark\n\n"
               f"{len(boots)} run(s), {SAMPLES} samples per workload per run after {WARMUPS} warm-ups. "
               "Each sample spans fork through wait4 and is measured in TSC ticks.\n\n"
               + "\n".join(rows) + "\n")
    (RESULTS / "summary.md").write_text(summary)
    print(summary)


def capture(boots, cc):
    settings = ("QEMU_SMP=" + os.environ.get("QEMU_SMP", "1"),
                "QEMU_TIMEOUT=" + os.environ.get("QEMU_TIMEOUT", "120"))
    qemu = shlex.split(make(*settings, "qemu_cmd", capture_output=True).stdout.strip())
    if not qemu or shutil.which(qemu[0]) is None:
        raise ValueError("QEMU is unavailable. Set QEMU_CMD to the course QEMU executable.")
    version = run(*qemu, "--version", capture_output=True).stdout.splitlines()[0]
    RESULTS.mkdir(parents=True, exist_ok=True)
    # use a fresh directory for each capture so older output cannot be mixed in
    captureDir = Path(mkdtemp(prefix="guest-", dir=RESULTS))
    metadata = {
        "commit": run("git", "rev-parse", "HEAD", capture_output=True).stdout.strip(),
        "host": platform.platform(),
        "qemu": version,
        "qemu_flags": make(*settings, "qemu_config_flags", capture_output=True).stdout.strip(),
        "compiler": run(cc, "--version", capture_output=True).stdout.splitlines()[0],
        "runtime_sha256": {name: hashlib.sha256((IMAGE / name).read_bytes()).hexdigest() for name in RUNTIME_FILES},
    }
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        metadata["host_cpu"] = next((line.split(":", 1)[1].strip() for line in cpuinfo.read_text().splitlines()
                                     if line.startswith("model name")), "unknown")
    (captureDir / "environment.json").write_text(json.dumps(metadata, indent=2) + "\n")

    logs = []
    for boot in range(1, boots + 1):
        print(f"Running guest boot {boot}/{boots}", flush=True)
        make(*settings, str(OUTPUT / "elfbench.out"))
        log = captureDir / f"boot-{boot}.out"
        for suffix in ("out", "debug", "failure", "time"):
            source = OUTPUT / f"elfbench.{suffix}"
            if source.exists():
                shutil.copyfile(source, captureDir / f"boot-{boot}.{suffix}")
        try:
            parse(log)
        except ValueError as error:
            raise ValueError(f"{error}. Inspect {log.with_suffix('.debug')} and {log.with_suffix('.failure')}.") from error
        logs.append(log)
    summarize(logs)
    for name in ("summary.md", "samples.csv"):
        shutil.copyfile(RESULTS / name, captureDir / name)
    print(f"Results and environment: {captureDir}")


def main():
    parser = argparse.ArgumentParser(description="Measure ELF launch and dlopen in the course kernel")
    parser.add_argument("--boots", type=int, default=3, help="number of fresh QEMU boots")
    parser.add_argument("--dlopen", action="store_true", help="include the guest runtime library loading workload")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--build-only", action="store_true", help="build and host-check the fixtures")
    mode.add_argument("--summarize", type=Path, nargs="+", help="summarize previously saved guest logs")
    args = parser.parse_args()
    if args.boots < 1:
        parser.error("--boots must be positive")
    logs = [path.resolve() for path in args.summarize or []]
    os.chdir(ROOT)
    if logs:
        summarize(logs)
    else:
        cc = build(args.dlopen)
        if not args.build_only:
            capture(args.boots, cc)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Benchmark failed: {error}")

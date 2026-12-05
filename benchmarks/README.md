# ELF startup benchmarks

Copy the `benchmarks/` directory into the repository root alongside `Makefile` and `dynhello.dir/`. The runner uses the repository's guest test harness and the exact `ld.so` and `libc.so.6` shipped with `dynhello.dir`. Run it on the x86-64 Linux course machine with its usual GCC, QEMU, GNU time, and disk-image tools.

```sh
python3 benchmarks/run.py
```

The optional runtime loading workload runs the same glibc executable with a path to a test library. It checks that `dlopen(RTLD_NOW)` succeeds, `dlsym` resolves the function, the function returns the expected value, and `dlclose` succeeds.

```sh
python3 benchmarks/run.py --dlopen
```

On course hosts that need the existing QEMU library workaround, prepend `LD_LIBRARY_PATH="$HOME/.local/lib"` to the command. Use `--build-only` to build the fixtures and check them with the bundled glibc on the host. Use `--boots 1` for a quicker guest run.

## What the numbers measure

| Workload | Child behavior |
|---|---|
| `fork_wait` | Exits immediately after fork |
| `fixed_elf` | Execs a fixed-address ELF that exits directly |
| `pie_no_interp` | Execs an interpreter-free PIE with the same assembly instructions |
| `glibc_pie` | Starts a dynamically linked glibc PIE and returns from `main` |
| `glibc_pie_dlopen` | Starts the same glibc PIE and loads, calls, and closes a shared library |

Each sample starts immediately before `fork` and ends when `wait4` returns. It includes the process lifecycle and guest scheduling. Counts are guest TSC ticks. The runner defaults to one vCPU and three fresh QEMU boots, with eight warm-ups and 128 recorded samples per workload per boot. It rotates workload order by round and prints only after timing ends. The summary reports the pooled median and nearest-rank p95.

## Presentation output

A successful run prints a Markdown table and saves `summary.md`, `samples.csv`, the per-boot logs, and `environment.json` in a new capture directory under `build/elf-bench-results/`. The environment record includes the kernel commit, host CPU, QEMU flags and version, compiler version, and glibc binary hashes.

Label the slide **Process launch latency in QEMU (guest TSC ticks)**. Include the vCPU count, acceleration mode, and number of samples per workload. Use the fork-only row for context. The fixed ELF and interpreter-free PIE rows share a payload. The glibc rows include the dynamic linker and libc startup. Cite the figures as measurements from that QEMU configuration.

If a workload fails, the runner preserves the guest logs and reports the failure without generating a summary for that capture. In the optional workload, exit codes 43, 44, and 45 indicate failure in `dlopen`, symbol lookup or invocation, and `dlclose`, respectively. The guest log prints the raw wait status, so divide those normal exit statuses by 256 to obtain the exit code.

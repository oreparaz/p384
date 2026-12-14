#!/usr/bin/env python3
"""Compare the original and fast P-384 verifiers using cyclebench-m4."""

import argparse
from pathlib import Path
import re
import subprocess
import tempfile


PROJECT = Path(__file__).resolve().parents[2]
ITERATIONS = (2, 10)
PASS = {"P384 benchmark OK", "P256 benchmark OK"}
M4_FLAGS = [
    "-mcpu=cortex-m4", "-mthumb", "-mfpu=fpv4-sp-d16", "-mfloat-abi=hard",
    "-ffreestanding", "-nostartfiles", "-g", "-Wall", "-Wextra",
]


def run(command, expected_codes=(0,)):
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120
    )
    if result.returncode not in expected_codes:
        raise SystemExit(f"{command[0]} exited {result.returncode}\n{result.stdout}")
    return result.stdout


def number(output, label):
    match = re.search(rf"^ *{re.escape(label)}: ([0-9]+)$", output, re.M)
    if not match:
        raise SystemExit(f"missing {label!r} in QEMU output\n{output}")
    return int(match[1])


def link_firmware(args, elf, flags, *sources):
    upstream = args.upstream
    run([
        args.gcc, *M4_FLAGS, f"-O{args.opt}", *flags,
        "-I", str(upstream), "-I", str(PROJECT), "-T", str(upstream / "m4/link.ld"),
        "-Wl,--gc-sections", "-Wl,--build-id=none", "-o", str(elf),
        *map(str, sources), str(upstream / "m4/startup.c"), str(upstream / "m4/semihost.c"),
    ])


def build(args, source, flags, elf, compressed, iterations, stack=False):
    options = [*flags, f"-DBENCH_ITERS={iterations}", f"-DBENCH_COMPRESSED={int(compressed)}"]
    if stack:
        options.append("-DBENCH_STACK")
    link_firmware(args, elf, options, PROJECT / "tests/benchmark_m4.c", source)


def execute(args, elf, plugin=None, success=PASS):
    command = [
        args.qemu, "-M", "mps2-an386", "-nographic", "-no-reboot",
        "-semihosting-config", "enable=on,target=native", "-kernel", str(elf),
    ]
    if plugin:
        command += ["-plugin", str(args.plugins / plugin), "-d", "plugin"]
    # Some QEMU versions report status 1 for upstream's SYS_EXIT call.
    # Require the firmware's success marker regardless of the host status.
    output = run(command, expected_codes=(0, 1))
    if success.isdisjoint(output.splitlines()):
        raise SystemExit(f"verification failed for {elf}\n{output}")
    return output


def measure(args, directory, name, source, flags, compressed):
    encoding = "compressed" if compressed else "uncompressed"
    stem = f"{name}-{encoding}"
    counts = []
    for iterations in ITERATIONS:
        elf = directory / f"{stem}-{iterations}.elf"
        build(args, source, flags, elf, compressed, iterations)
        timing = execute(args, elf, "libm4_cycles.so")
        instructions = execute(args, elf, "libinsn_count.so")
        if number(timing, "undecoded instructions") != 0:
            raise SystemExit(f"incomplete cycle estimate for {elf}\n{timing}")
        counts.append((
            number(timing, "insns executed"),
            number(instructions, "insns retired"),
            number(timing, "m4 pessimistic core cycles"),
        ))
        (directory / f"{stem}-{iterations}.log").write_text(timing + instructions)
    estimates = [(b - a) / (ITERATIONS[1] - ITERATIONS[0])
                 for a, b in zip(*counts)]
    # Counter totals can include different fixed semihosting overhead.
    if abs(estimates[0] - estimates[1]) > 2:
        raise SystemExit(f"instruction counters disagree for {stem}: {estimates[:2]}")
    size_output = run([args.size, "-A", str(elf)])
    sections = dict(re.findall(r"^(\.[\w.]+)\s+(\d+)\s+", size_output, re.M))
    flash = sum(int(sections.get(s, 0)) for s in (".vectors", ".text", ".data"))
    static_ram = sum(int(sections.get(s, 0)) for s in (".data", ".bss"))
    stack_elf = directory / f"{stem}-stack.elf"
    build(args, source, flags, stack_elf, compressed, 0, stack=True)
    stack = number(execute(args, stack_elf), "stack bytes")
    print(f"{name:16} {encoding:12} {estimates[0]:12,.0f} {estimates[2]:12,.0f}"
          f" {flash:8,} {static_ram:8,} {stack:8,}", flush=True)
    return estimates[2]


def smoke(args, directory, flags):
    for compressed in (False, True):
        encoding = "compressed" if compressed else "uncompressed"
        elf = directory / f"smoke-{encoding}.elf"
        build(args, PROJECT / "p384.c", flags, elf, compressed, 0, stack=True)
        stack = number(execute(args, elf), "stack bytes")
        if not 0 < stack <= 10000:
            raise SystemExit(f"stack budget exceeded for {encoding} key: {stack} bytes")
        print(f"{encoding}: verification and stack check passed ({stack} bytes)")
    elf = directory / "internal.elf"
    link_firmware(args, elf, [*flags, "-DP384_TEST_M4"], PROJECT / "tests/test_internal.c")
    print(execute(args, elf, success={"SHA-384, scalar recoding, and ECDSA edge cases passed"}),
          end="")


def report_code_size(args, directory, name, source, flags):
    obj = directory / f"{name}.o"
    run([args.gcc, *M4_FLAGS, f"-O{args.opt}", *flags, "-c", str(source), "-o", str(obj)])
    sections = run([args.size, "-A", str(obj)])
    text_bytes = re.search(r"^\.text\s+(\d+)\s+", sections, re.M)
    if not text_bytes:
        raise SystemExit(f"missing .text size for {obj}\n{sections}")
    print(f"{name}: {int(text_bytes[1]):,} bytes in the standalone verifier's .text")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path, help="cyclebench-m4 checkout")
    parser.add_argument("--plugins", type=Path, help="directory containing both built plugins")
    parser.add_argument("--gcc", default="arm-none-eabi-gcc")
    parser.add_argument("--size", default="arm-none-eabi-size")
    parser.add_argument("--qemu", default="qemu-system-arm")
    parser.add_argument("--opt", choices=("0", "g", "1", "2", "3", "s", "z", "fast"))
    parser.add_argument("--smoke", action="store_true", help="run correctness checks without plugins")
    parser.add_argument("--backend", choices=("fast", "compact"), default="fast")
    parser.add_argument("--window", type=int, choices=range(2, 9), help="generator window")
    parser.add_argument("--compact-loop", action="store_true", help="keep the field loop rolled")
    parser.add_argument("--skip-original", action="store_true", help="skip the original P-384 build")
    parser.add_argument("--p256", type=Path, help="include an oreparaz/p256 checkout as a reference")
    parser.add_argument("--output", type=Path, help="directory for generated ELF files and logs")
    args = parser.parse_args()
    if args.compact_loop and args.backend != "compact":
        parser.error("--compact-loop requires --backend compact")
    args.opt = args.opt or ("s" if args.backend == "compact" else "2")
    window = args.window or (5 if args.backend == "compact" else 8)
    flags = [f"-DP384_G_WINDOW={window}"]
    label = f"{args.backend}-w{window}"
    if args.backend == "compact":
        flags.append("-DP384_COMPACT_FIELD")
    if args.compact_loop:
        flags.append("-DP384_COMPACT_LOOP")
        label += "-loop"
    args.upstream = args.upstream.resolve()
    if args.plugins:
        args.plugins = args.plugins.resolve()
    elif not args.smoke:
        args.plugins = args.upstream / "plugin"
        run(["make", "-C", str(args.plugins), "all", "test"])
    directory = args.output
    if directory is None:
        directory = Path(tempfile.mkdtemp(prefix="p384-cyclebench-m4-"))
    directory = directory.resolve()
    directory.mkdir(exist_ok=True, parents=True)

    print(run([args.gcc, "--version"]).splitlines()[0], flush=True)
    print(run([args.qemu, "--version"]).splitlines()[0], flush=True)
    print(f"Artifacts: {directory}")
    if args.smoke:
        smoke(args, directory, flags)
        return
    print(f"Optimization -O{args.opt}, subtracting {ITERATIONS[0]} from {ITERATIONS[1]} calls")
    original_source = PROJECT.parent / "p384.c"
    if args.p256:
        p256_dir = args.p256.resolve()
        p256_source = p256_dir / "p256.c"
        p256_flags = ["-DBENCH_P256", "-I", str(p256_dir)]
        report_code_size(args, directory, "oreparaz-p256", p256_source, p256_flags)
    if not args.skip_original:
        report_code_size(args, directory, "original", original_source, [])
    report_code_size(args, directory, label, PROJECT / "p384.c", flags)
    print("verifier         key              insns/call  cycles/call    flash  data+bss    stack",
          flush=True)
    if args.p256:
        measure(args, directory, "oreparaz-p256", p256_source, p256_flags, compressed=False)
    for compressed in (False, True):
        if not args.skip_original:
            original = measure(args, directory, "original", original_source, [], compressed)
        measured = measure(args, directory, label, PROJECT / "p384.c", flags, compressed)
        if not args.skip_original:
            print(f"Cycle speedup {original / measured:.3f}x", flush=True)


if __name__ == "__main__":
    main()

# P-384 benchmarks

`p384-fast` is **NOT constant-time**. These benchmarks measure public-input
signature verification. [Usage and timing constraint](README.md)

## Apple M3

Medians of three runs with Apple Clang 21 and `-O3` on the same short
OpenSSL fixture.

| Verifier | Uncompressed key | Compressed key |
| --- | ---: | ---: |
| Fast arm64 assembly | 143 µs | 173 µs |
| Fast portable C | 280 µs | 303 µs |
| BearSSL-based baseline | 3,656 µs | 3,756 µs |
| Assembly speedup | 25.6× | 21.7× |

On that Mac the assembly build measured 2,759 bytes of stack, including
the assembly allowance, and 6,960 bytes of read-only constants. Across
the original fast release test matrix the largest measured combined stack
and constant-data footprint was 10,358 bytes. These totals exclude code
and caller buffers.

From the repository root, use separate build directories for each toolchain
or optimization setting.

```sh
make -C p384-fast bench BENCH_ITERATIONS=6000
make -C p384-fast bench-baseline BENCH_ITERATIONS=1000
make -C p384-fast P384_BACKEND=portable bench BENCH_ITERATIONS=4000
```

## Cortex-M4

The compact backend at `-Os` reduces the verifier's compiled code from
41,076 B to 4,104 B and takes roughly half the cycles of the previous fast
backend. The width-5 configuration uses a 768-byte generator table and
produces a 7,152-byte uncompressed-key benchmark image. The standalone
width-5 object has 6,008 bytes of code and read-only data combined.

## Compact backend options

| Build | Verifier code | Generator table | Flash image | Measured RAM | Uncompressed cycles | Compressed cycles |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Original `-O2` | 8,516 B | 0 B | 11,048 B | 3,532 B | 75,515,390 | 79,543,909 |
| Original `-Os` | 6,784 B | 0 B | 9,264 B | 3,484 B | 91,609,373 | 96,247,799 |
| Previous fast `-O2`, width 8 | 41,076 B | 6,144 B | 49,400 B | 2,896 B | 24,880,569 | 26,706,499 |
| Compact `-Os`, width 2, rolled | 3,884 B | 96 B | 6,264 B | 2,480 B | 19,726,454 | 20,829,112 |
| Compact `-Os`, width 2 | 4,064 B | 96 B | 6,440 B | 2,512 B | 14,466,539 | 15,215,672 |
| Compact `-Os`, width 3 | 4,108 B | 192 B | 6,584 B | 2,512 B | 13,638,502 | 14,387,635 |
| Compact `-Os`, width 4 | 4,104 B | 384 B | 6,768 B | 2,512 B | 13,296,499 | 14,045,632 |
| **Compact default `-Os`, width 5** | **4,104 B** | **768 B** | **7,152 B** | **2,512 B** | **12,976,362** | **13,725,495** |
| Compact `-Os`, width 6 | 4,104 B | 1,536 B | 7,920 B | 2,512 B | 12,771,568 | 13,520,701 |
| Compact `-Os`, width 7 | 4,104 B | 3,072 B | 9,456 B | 2,512 B | 12,526,362 | 13,275,495 |
| Compact `-Os`, width 8 | 4,100 B | 6,144 B | 12,528 B | 2,512 B | 12,434,298 | 13,183,431 |

Verifier code is the standalone object's `.text` section. Flash image is
the full uncompressed-key benchmark firmware, including the tables and
harness. Compressed-key firmware images grow by 8 to 16 bytes. Measured
RAM is static RAM plus the stack high-water mark below the benchmark caller.
All builds used zero static RAM and heap. Each build measured the same RAM
for both key encodings.

Width 3 fits the image in 6,584 bytes at about 5% more cycles than width 5.
Width 8 saves about 4% of the cycles at the cost of another 5,376 bytes of
flash. The rolled width-2 build saves the last 176 bytes compared with
unrolled width 2 and takes about 36% more cycles.

The compact backend shares a single Montgomery kernel across field
multiplication, squaring, and conversions. It exploits the sparse P-384
modulus and uses `UMAAL` on Thumb-2 Armv7E-M, with a C multiplication
fallback. It also uses a looped SHA-384 compression round. The generator
table is generated offline and only the chosen prefix is compiled in.

### Matched compiler and table settings

Both builds below used `-Os` and a width-5 generator table of 768 B.

| Backend | Uncompressed cycles | Compressed cycles | Measured RAM | Firmware flash |
| --- | ---: | ---: | ---: | ---: |
| Fiat-Crypto C | 28,902,416 | 30,831,133 | 2,932 B | 41,448 B |
| Compact | 12,976,362 | 13,725,495 | 2,512 B | 7,152 B |

The matched builds isolate the backend changes from the generator window
and optimization level. The compact multiply routine occupies 484 B in
the firmware and also handles squaring and Montgomery conversions. In a
matched prototype, the looped SHA-384 saved 1,840 B of flash with little
cycle impact on the short message. The SHA-384 schedule shrank from 80
words to a 16-word ring.

## Compiler optimization sweep

All rows use the compact backend with generator window 5, Arm GCC 13.3.1,
and the same OpenSSL fixture. Flash is for the uncompressed-key firmware.
RAM measurements match across both key encodings. All builds have zero
static RAM.

| GCC flag | Uncompressed cycles | Compressed cycles | Measured RAM | Firmware flash |
| --- | ---: | ---: | ---: | ---: |
| `-O0` | 106,118,919 | 113,177,215 | 2,408 B | 12,520 B |
| `-Og` | 19,740,596 | 20,993,655 | 2,076 B | 7,376 B |
| `-O1` | 14,222,104 | 15,071,786 | 2,808 B | 7,736 B |
| `-O2` | 13,864,609 | 14,710,365 | 2,536 B | 8,336 B |
| `-O3` | 13,035,940 | 13,901,419 | 3,096 B | 22,640 B |
| `-Ofast` | 13,034,965 | 13,900,444 | 3,096 B | 22,640 B |
| `-Os` | 12,976,362 | 13,725,495 | 2,512 B | 7,152 B |
| `-Oz` | 12,976,362 | 13,725,495 | 2,512 B | 7,152 B |

`-Os` and `-Oz` tied for the smallest image and the fewest estimated
cycles. `-Og` touched 436 fewer stack bytes than `-Os` and used about 52%
more cycles with an uncompressed key.

To reproduce the sweep from the repository root with the tools below, run

```sh
for level in 0 g 1 2 3 fast s z; do
  python3 p384-fast/tests/tools/cyclebench_m4.py /tmp/cyclebench-m4 \
    --backend compact --window 5 --skip-original --opt "$level" \
    --output "build/m4-w5-O$level"
done
```

## Comparison with oreparaz/p256

Both builds use Arm GCC 13.3.1 at `-Os`, uncompressed public keys, and the
same three-byte message (`hi\n`). Each uses its own curve, hash and valid
signature. The P-256 signature and key come from the upstream demo at
`d7a8c42`. [Upstream P-256 fixture](https://github.com/oreparaz/p256/blob/d7a8c42ddf72ddbd6186bb28d19a853e7deeb333/demo.c)

| Verifier | Uncompressed cycles | Measured RAM | Firmware flash |
| --- | ---: | ---: | ---: |
| `oreparaz/p256` | 18,923,094 | 2,500 B | 11,472 B |
| `p384-fast` compact, width 5 | 12,976,362 | 2,512 B | 7,152 B |

The compact P-384 build uses about 31% fewer estimated cycles and 4,320 B
less flash in this comparison. It touched 12 additional bytes of stack.
Both images use zero static RAM.

## Previous fast backend comparison

With `cyclebench-m4` and its default `-O2` optimization, estimated
verification speed improves by **3.04× with an uncompressed key** and
**2.98× with a compressed key** compared with the original P-384 verifier.

| Key | Verifier | Executed instructions | Estimated cycles | Flash image | Stack touched |
| --- | --- | ---: | ---: | ---: | ---: |
| Uncompressed | Original | 53,265,585 | 75,515,390 | 11,048 B | 3,532 B |
| Uncompressed | Fast | 18,700,977 | 24,880,569 | 49,400 B | 2,896 B |
| Compressed | Original | 56,111,137 | 79,543,909 | 11,064 B | 3,532 B |
| Compressed | Fast | 20,078,901 | 26,706,499 | 49,416 B | 2,896 B |

The flash image includes the benchmark driver, startup code, linked code and
read-only data. Both images have zero bytes of `.data` and `.bss`. The fast
verifier uses the portable 32-bit C backend on Cortex-M4. Its 6,144-byte
generator table lives with the read-only data, and most of the remaining
image growth comes from the unrolled field arithmetic.

For the fast uncompressed-key build, `-O3` used 24.34 million estimated
cycles and a 69,032-byte image. `-Os` used 27.66 million estimated cycles and
a 46,816-byte image. At those same optimization levels the original used
74.52 million and 91.61 million estimated cycles respectively.

## Method

- All builds used Arm GCC 13.3.1 with `-mcpu=cortex-m4 -mthumb
  -mfpu=fpv4-sp-d16 -mfloat-abi=hard -ffreestanding` and the optimization
  level shown in the table. The original was built from `4f72d36`.
- The firmware repeatedly verifies the same valid three-byte OpenSSL
  fixture. Each build also checks that altering the message fails
  verification. For each key encoding, subtract the 2-call totals from
  the 10-call totals and divide by 8. This removes the fixed startup,
  correctness checks and semihosting costs.
- Both upstream plugins ran on `qemu-system-arm -M mps2-an386`. They agreed
  on the per-call instruction counts after subtraction, and the timing
  plugin reported zero undecoded instructions. The cycle numbers are
  pessimistic zero-wait-state estimates for this fixture. Real MCU results
  depend on flash and bus wait states, among other board characteristics.
- Stack touched is the observed high-water mark below the caller's SP
  for a valid and altered message. A separate firmware measures it so
  the stack paint and scan stay outside the cycle runs.

## Reproduce Cortex-M4

With the cross compiler, Python 3 and plugin-enabled QEMU available,
run from the repository root.

```sh
git clone https://github.com/oreparaz/cyclebench-m4.git /tmp/cyclebench-m4
git -C /tmp/cyclebench-m4 checkout 6de1627eef9e92447386003e6925eb9e1537e75a
python3 p384-fast/tests/tools/cyclebench_m4.py /tmp/cyclebench-m4 --output build/m4
```

The command builds the upstream plugins and their timing-model unit test.
The output directory contains the firmware ELFs and raw counter logs. To
sweep compact configurations, use separate directories for each result.

```sh
python3 p384-fast/tests/tools/cyclebench_m4.py /tmp/cyclebench-m4 \
  --backend compact --window 2 --compact-loop --output build/m4-smallest
python3 p384-fast/tests/tools/cyclebench_m4.py /tmp/cyclebench-m4 \
  --backend compact --output build/m4-compact
python3 p384-fast/tests/tools/cyclebench_m4.py /tmp/cyclebench-m4 \
  --backend compact --window 8 --skip-original --output build/m4-compact-w8
python3 p384-fast/tests/tools/cyclebench_m4.py /tmp/cyclebench-m4 \
  --backend fast --window 5 --opt s --skip-original --output build/m4-matched-fiat
```

Compact runs default to `-Os`. Override the level with `--opt`, for example `--opt 2`.

Add the uncompressed P-256 reference with `--p256`.

```sh
git clone https://github.com/oreparaz/p256.git /tmp/oreparaz-p256
git -C /tmp/oreparaz-p256 checkout d7a8c42ddf72ddbd6186bb28d19a853e7deeb333
python3 p384-fast/tests/tools/cyclebench_m4.py /tmp/cyclebench-m4 \
  --backend compact --skip-original --p256 /tmp/oreparaz-p256 \
  --output build/m4-p256-comparison
```


The reported run used QEMU 10.0.0 with the matching v10 public plugin header.
For that setup, build the unchanged plugins against the matching QEMU header
and pass the resulting directory via `--plugins`.

```sh
cp -R /tmp/cyclebench-m4/plugin /tmp/cyclebench-m4-plugin-v10
curl -fsSL https://raw.githubusercontent.com/qemu/qemu/v10.0.0/include/qemu/qemu-plugin.h \
  -o /tmp/cyclebench-m4-plugin-v10/qemu-plugin.h
make -C /tmp/cyclebench-m4-plugin-v10 all test
python3 p384-fast/tests/tools/cyclebench_m4.py /tmp/cyclebench-m4 \
  --plugins /tmp/cyclebench-m4-plugin-v10 --output build/m4
```

[cyclebench-m4 source and timing model](https://github.com/oreparaz/cyclebench-m4/tree/6de1627eef9e92447386003e6925eb9e1537e75a)

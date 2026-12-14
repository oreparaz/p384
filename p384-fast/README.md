# p384-fast

> [!WARNING]
> **`p384-fast` is NOT constant-time.** All backends use data-dependent
> branches and table lookups. Use them only for ECDSA verification when
> the message, signature, and public key are all public. Use constant-time
> code for operations that handle secrets.

The verifier uses P-384 with SHA-384, preserves the baseline `p384_verify`
API, and selects s2n-bignum assembly on supported arm64 and x86-64 targets.
The portable C99 backend uses Fiat-Crypto field arithmetic with 64-bit or
32-bit limbs. [Repository and API guide](../README.md)

The verifier interleaves both scalar multiplications with signed digits and
keeps the result in Jacobian coordinates for the final signature comparison.
The default 6,144-byte read-only generator table contains the odd multiples
from `G` through `127G`. It is generated offline and compiled into the library.
For the public key, the multiplication uses the input point and its negation.
A verification uses zero heap memory and requires zero runtime table setup.

## Build and use

```sh
make -j test lib
cc -std=c99 -O3 demo.c build/libp384.a -o build/linked-demo
./build/linked-demo
```

```c
p384_ret_t p384_verify(const uint8_t *msg, size_t msg_len,
                       const uint8_t *sig, size_t sig_len,
                       const uint8_t *pk, size_t pk_len);
```

- The message is hashed with SHA-384. Pass `NULL` with length zero for an
  empty message.
- The signature is the 96-byte IEEE P1363 form with two 48-byte big-endian
  integers `r || s`. Both ECDSA forms of `s` are accepted. Convert a DER
  signature to this fixed-width format before calling.
- The SEC 1 public key is 97 bytes for `04 || X || Y` or 49 bytes for
  `02 || X` and `03 || X`. Each coordinate is 48 bytes, big-endian.
- The result is `P384_SUCCESS` for a valid signature or
  `P384_INVALID_SIGNATURE` for all other inputs.

For the portable build, use `make P384_BACKEND=portable test lib`. It writes
to `build-portable/`. You can also compile `p384.c` directly with the included
file layout. Use separate build directories when switching compilers or flags.

## Compact builds

`make P384_BACKEND=compact test lib` builds with `-Os`, a 32-bit compact
field kernel, and a width-5 generator table. Set `P384_G_WINDOW` from 2
to 8 to trade read-only table space for fewer point additions. On
Cortex-M4, set `P384_COMPACT_LOOP=1` to keep the field loop rolled and
save a little more code. For a cross build, set `CC` and `AR` for your Arm
toolchain and use `make lib`. A direct C build can select the compact
backend with `-DP384_COMPACT_FIELD`.

[Cortex-M4 size and speed options](../BENCHMARK.md#compact-backend-options)

## Reproduce the table

```sh
make precompute
make check-table
```

The generator uses Python 3.8 or later. Ordinary builds consume the
checked-in `precomputed.inc` and run entirely offline with the C toolchain.

## Compiler options

| Direct compiler option | Effect |
| --- | --- |
| `-DP384_COMPACT_FIELD` | Selects the compact 32-bit field kernel and compact SHA-384. |
| `-DP384_G_WINDOW=N` | Selects a generator window from 2 to 8. Defaults to 5 for compact and 8 otherwise. |
| `-DP384_COMPACT_LOOP` | Keeps the compact field loop rolled on supported Armv7E-M builds. |
| `-DP384_FORCE_32BIT` | Selects 32-bit limbs for the Fiat-Crypto C backend. |
| `-DP384_USE_ASM` | Selects the non-compact 64-bit path with matching s2n-bignum assembly objects. The Makefile selects it automatically on supported targets. |

For a direct compact build of the library object using the Cortex-M4
benchmark ABI, run from the repository root.

```sh
arm-none-eabi-gcc -std=c99 -Os -mcpu=cortex-m4 -mthumb \
  -mfpu=fpv4-sp-d16 -mfloat-abi=hard -ffreestanding \
  -DP384_COMPACT_FIELD -DP384_G_WINDOW=5 -c p384-fast/p384.c -o p384.o
```

Match the floating-point ABI to the rest of your firmware. Compile
`p384.c` and keep its included files in their relative locations.

## Tests and benchmarks

`make test` runs the shared root corpus plus the fast internal tests,
including compact field differential checks in compact builds. `make stack`
checks an instrumented 10,000-byte stack budget. An additional 512 bytes
are allowed for uninstrumented assembly leaf frames inside that budget.
[Local CI](../README.md#local-checks-and-ci)

All measured cycle counts, flash and RAM data, compiler comparisons, and
benchmark commands are in one place. [Benchmark guide](../BENCHMARK.md)

## Source and fixture provenance

- The SHA-384 code and original P-384 test corpus come from the sibling
  repository at `4f72d36`. It derives the SHA-384 code from BearSSL 0.6.
  [Baseline documentation](../README.md) · [BearSSL license](LICENSE)
- The portable field routines are selected from Fiat-Crypto commit
  `671992864ebbda0be35224c69e03673c89092522`. The import script checks the
  upstream source digests.
  [Upstream source](https://github.com/mit-plv/fiat-crypto/tree/671992864ebbda0be35224c69e03673c89092522/fiat-c/src) · [MIT license](vendor/fiat/LICENSE-MIT)
- Assembly kernels are imported from s2n-bignum commit
  `aa59eba476b9f08fd1f09b6db5ede656f2f48eb0`. The import script gives
  the symbols a library-specific prefix.
  [Upstream source](https://github.com/awslabs/s2n-bignum/tree/aa59eba476b9f08fd1f09b6db5ede656f2f48eb0) · [License](vendor/s2n/LICENSE)
- The derived Wycheproof fixture retains its Apache 2.0 license.
  [Fixture license](../tests/vectors/WYCHEPROOF-LICENSE)

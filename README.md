# p384

Two C99 ECDSA verifiers for NIST P-384 (`secp384r1`) with SHA-384.
Both expose the same length-checked API, support compressed and uncompressed
SEC 1 public keys, and use zero heap memory.

> [!WARNING]
> **`p384-fast` is NOT constant-time.** It is intended for signature verification
> when the message, signature, and public key are all public. Its runtime and
> memory access depend on those inputs. Use a constant-time implementation
> for any operation that handles secrets.

| Build | Source | Use |
| --- | --- | --- |
| BearSSL-based baseline | [p384.c](p384.c) | Single-file C99 build with BearSSL's constant-time elliptic-curve arithmetic. |
| Variable-time fast verifier | [p384-fast/](p384-fast/) | Native assembly when supported, portable C, or the compact build for embedded targets. |

Choose one implementation per binary. Both export `p384_verify`.
[Measurements and reproduction commands](BENCHMARK.md)

## Quick start

From the repository root, with a C compiler and GNU Make installed.

```sh
make lib                         # build/libp384.a
make -C p384-fast lib           # p384-fast/build/libp384.a
make -C p384-fast P384_BACKEND=compact lib  # p384-fast/build-compact-w5/libp384.a
```

Use `make demo` for the baseline demo or `make -C p384-fast demo` for the fast
demo. Each verifies a checked-in signature and prints `OK`. See the fast
build options and a Cortex-M4 command. [Fast build guide](p384-fast/README.md)

## API

```c
p384_ret_t p384_verify(const uint8_t *msg, size_t msg_len,
                       const uint8_t *sig, size_t sig_len,
                       const uint8_t *pk, size_t pk_len);
```

- `msg` contains the bytes being authenticated. Pass a null pointer with a
  length of zero for an empty message.
- `sig` is 96 bytes in IEEE P1363 format. The big-endian integers `r` and
  `s` each occupy 48 bytes, including any leading zero bytes. OpenSSL's
  default ECDSA signature output is ASN.1 DER. Decode the two integers and
  pad each to 48 bytes before calling the verifier.
- `pk` is a SEC 1 encoded public key. An uncompressed key is 97 bytes
  (`04 || X || Y`). A compressed key is 49 bytes (`02 || X` for even
  `Y` and `03 || X` for odd `Y`). Coordinates use unsigned 48-byte
  big-endian encoding.

The verifier returns `P384_SUCCESS` for a valid signature and
`P384_INVALID_SIGNATURE` for invalid input or a verification failure. The
explicit key and signature lengths let it reject truncated and oversized
encodings. Both forms of `s` allowed by ECDSA are accepted.

### Bootloader integration

**Both return codes are nonzero.** A Boolean test such as
`if (p384_verify(...))` would accept an invalid signature. Compare the
result explicitly and stop on any other value.

```c
if (p384_verify(image, image_len, sig, sig_len, trusted_key, key_len)
        != P384_SUCCESS) {
    return BOOT_REJECT;
}
```

Use a trusted key provisioned independently of the image. Check buffer bounds
and length arithmetic before the call. Authenticate every byte that can
influence execution, including security-relevant metadata, and prevent changes
to those bytes between verification and execution. Enforce rollback policy
separately. Verify stack and watchdog margins with the release compiler,
interrupt load and largest supported image on the target.

Copy the root `p384.c` and `p384.h` into an application to use the baseline
without the Makefile. The baseline is generated from BearSSL 0.6 and includes
a small SEC 1 key adapter.

## Regenerate the amalgamation

The script uses Python 3 to verify the archive checksum and combine the
selected BearSSL sources with the P-384 adapter. The output is reproducible.
With no archive argument the script downloads the official release over
HTTPS. Supply the archive path for offline regeneration.

```sh
./script/amalgamate.sh
./script/amalgamate.sh --check /path/to/bearssl-0.6.tar.gz
```

The SHA-256 digest for `bearssl-0.6.tar.gz` is
`6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14`.
[BearSSL 0.6 archive](https://www.bearssl.org/bearssl-0.6.tar.gz)

## Local checks and CI

```sh
./script/ci.sh                  # native checks for both implementations
python3 tests/tools/deep.py     # parallel differential tests (Go and Python 3)
./script/ci.sh sanitizers       # AddressSanitizer and UndefinedBehaviorSanitizer
./script/ci.sh regenerate       # verify the BearSSL amalgamation and generator table
nix --extra-experimental-features 'nix-command flakes' develop
```

The native check uses the shared offline corpus of 30 NIST CAVP,
280 Wycheproof, 4 RFC 6979-based, and 1,000 Go-generated cases. It also runs API, internal
arithmetic, SHA-384, and stack checks. The compact runs cover all generator
windows from 2 through 8. Stack budgets are checked in regular builds.
The sanitizer job runs the functional tests with ASan and UBSan.
Runtime tests work with GCC or Clang and GNU Make.
Regeneration uses Python 3 and curl. Set `BEARSSL_ARCHIVE` to use a local
archive and `CC` to choose a compiler.

GitHub Actions runs the same script on Linux and macOS, plus sanitizer,
32-bit, and cross-architecture checks. The Cortex-M4 smoke check also runs
locally with Arm GCC, QEMU, and a `cyclebench-m4` checkout.

```sh
./script/ci.sh m4 /path/to/cyclebench-m4
```

See the toolchain and QEMU setup in the benchmark guide. [Benchmark guide](BENCHMARK.md#reproduce-cortex-m4)

### Differential verification

The separate Linux CI job runs [deep.py](tests/tools/deep.py). It uses all
logical CPUs by default. Set `JOBS=4` to limit parallelism. It requires Go
(tested with 1.23.1), Python 3, Make and a C compiler. No external Go
packages or downloaded test data are needed.

The [generator](tests/tools/differential.go) checks every expected result
with Go’s P-384 key decoder and ECDSA verifier before replaying the same
2,908 positive and 10,480 negative inputs on each of 12 native builds.
These cover the baseline, automatic backend, portable C with native and
forced 32-bit limbs, compact windows 2–8, and compact loop mode at window 5.
The output directory under `build-ci/` retains the binaries and shards.
To repeat a failing shard, run `<profile>/p384_vectors <shard> <row-count>`
with the printed paths and the number of lines in the shard.

- Test both key encodings and both valid values of s for each ordinary
  signature. Reject swapped scalars, unrelated valid keys, changed lengths,
  and every single-bit mutation of a 129-byte example, its signature and keys.
- Sign messages of every length from 0 through 511 bytes. Check images of
  65,535, 65,536, 65,537 and 1,048,576 bytes with single-bit changes at
  the beginning, midpoint and end.
- Choose verification points near zero, the order n and the field prime p.
  Solving for the public key exercises the rare valid x = r+n case and
  distinguishes it from an out-of-range signature. Reject sums at infinity.

The shared API tests sweep all SEC 1 tags and input lengths through one
extra byte. Internal tests use controlled digests near n, including values
infeasible to obtain by hashing a chosen message. With a zero digest and
r = s = 2, the verification point equals the public key. This lets the tests
detect skipped on-curve checks and acceptance of x = p+2 as x = 2.

### Fixture provenance

- [RFC 6979 Appendix A.2.6](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.6)
  supplies the two P-384/SHA-384 signatures. Each is also tested against
  the other message as a negative control.

- NIST FIPS 186-4 ECDSA archive, SHA-256
  `fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752`.
  [CAVP archive](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-4ecdsatestvectors.zip)
- C2SP Wycheproof commit `c0cfeee0654850a5f407628a00381e6e685227cd`,
  SHA-256 `e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be`.
  [P-384 P1363 vectors](https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json)
- The Go fixtures were generated with Go 1.23.1's standard library.
  [Generator](tests/tools/generate_go_vectors.go)
- The OpenSSL fixture contains the signature of `hi\n` generated with
  OpenSSL 4.1.0 and independently verified by the OpenSSL CLI.
  [Fixture](tests/openssl_fixture.h)

To refresh the NIST and Wycheproof files, pass the original archive
and JSON file to the importer. The Go generator emits a new random
fixture set each run.

```sh
python3 tests/tools/import_vectors.py 186-4ecdsatestvectors.zip ecdsa_secp384r1_sha384_p1363_test.json
go run tests/tools/generate_go_vectors.go > tests/vectors/go.txt
```

## License and credits

The library is MIT licensed. It includes code from Thomas Pornin's BearSSL
0.6 release and follows the amalgamation workflow of oreparaz/p256.
[License](LICENSE) · [BearSSL](https://www.bearssl.org/) · [oreparaz/p256](https://github.com/oreparaz/p256)

The fast verifier includes selected Fiat-Crypto and s2n-bignum code. Its
source and fixture provenance, including the upstream notices, is documented
with the fast build. [Fast verifier credits](p384-fast/README.md#source-and-fixture-provenance)

The derived Wycheproof fixture retains its Apache 2.0 license.
[Wycheproof license](tests/vectors/WYCHEPROOF-LICENSE)

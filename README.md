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
./script/ci.sh sanitizers       # AddressSanitizer and UndefinedBehaviorSanitizer
./script/ci.sh regenerate       # verify the BearSSL amalgamation and generator table
nix --extra-experimental-features 'nix-command flakes' develop
```

The native check uses the shared offline corpus of 30 NIST CAVP,
280 Wycheproof, and 1,000 Go-generated cases. It also runs API, internal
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

### Fixture provenance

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

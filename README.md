# p384

`p384` verifies ECDSA signatures over NIST P-384 (`secp384r1`) with SHA-384.
`p384.c` is generated directly from the official BearSSL 0.6 release
archive. It combines BearSSL's i31 arithmetic, P-384 point formulas,
ECDSA verifier, and SHA-384 routines with a small SEC 1 key adapter and
a length-checked public API. Copy `p384.c` and `p384.h` into your project
and compile as C99. The verifier uses the C standard library and allocates
no heap memory.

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

## Demo

```sh
cc -std=c99 -Os p384.c demo.c -o demo
./demo
```

The demo verifies the checked-in OpenSSL fixture and prints `OK`.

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

## Tests

```sh
make -j
```

The default target runs the demo, API checks, offline vector corpus,
SHA-384 and digest reduction checks, and stack-depth check with Clang or GCC. The corpus includes the 30 NIST
CAVP P-384/SHA-384 `SigVer` and `SigGen` cases, all 280 Wycheproof
P-384/SHA-384 P1363 cases, and 1,000 Go-generated signatures. The Go
tests cover both key encodings, altered messages, and SHA-384 padding
boundaries. Go, OpenSSL, Python, and network access are optional for
fixture regeneration.

`make stack` measures the verifier's instrumented call-stack depth in
both key formats and checks an 8 KiB regression budget. The measurement
spans verifier function entries in the instrumented binary. Compiler
options and the target ABI affect stack use.

CI runs the full suite on Linux, 32-bit Linux, macOS, and big-endian
s390x. It also runs the stack check on AArch64, PowerPC64LE, ARMv6,
ARMv7, and RISC-V 64. Use `make clean` or a separate `BUILD_DIR` when
switching toolchains.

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

The derived Wycheproof fixture retains its Apache 2.0 license.
[Wycheproof license](tests/vectors/WYCHEPROOF-LICENSE)

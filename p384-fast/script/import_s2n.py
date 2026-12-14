#!/usr/bin/env python3
"""Import selected s2n-bignum kernels from the pinned upstream checkout."""

import pathlib
import subprocess
import sys

REV = "aa59eba476b9f08fd1f09b6db5ede656f2f48eb0"
KERNELS = (
    "bignum_montmul_p384_alt",
    "bignum_montsqr_p384_alt",
    "p384_montjdouble_alt",
    "p384_montjmixadd_alt",
)


def main():
    src = pathlib.Path(sys.argv[1]).resolve()
    dst = pathlib.Path(__file__).resolve().parents[1] / "vendor" / "s2n"
    head = subprocess.check_output(["git", "-C", src, "rev-parse", "HEAD"], text=True).strip()
    if head != REV:
        raise SystemExit(f"expected s2n-bignum {REV}, got {head}")
    def read_upstream(path):
        return subprocess.check_output(["git", "-C", src, "show", f"{REV}:{path}"])

    for arch in ("arm", "x86_att"):
        target = dst / arch
        target.mkdir(parents=True, exist_ok=True)
        header = f"_internal_s2n_bignum_{arch}.h"
        (target / header).write_bytes(read_upstream(f"include/{header}"))
        for name in KERNELS:
            source = read_upstream(f"{arch}/p384/{name}.S")
            # Give these vendored symbols a private namespace even in static links.
            (target / f"{name}.S").write_bytes(
                source.replace(name.encode("ascii"), ("p384_fast_" + name).encode("ascii")))
    for name in ("LICENSE", "NOTICE"):
        (dst / name).write_bytes(read_upstream(name))



if __name__ == "__main__":
    main()

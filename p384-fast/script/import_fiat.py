#!/usr/bin/env python3
"""Extract the field operations used by the portable verifier from Fiat-Crypto."""

import hashlib
import pathlib
import re
import sys

REV = "671992864ebbda0be35224c69e03673c89092522"
EXPECTED_SHA256 = {
    "p384_32.c": "fdf06dfc9854b6b688df4c4818ddc08c38a5a6ec9220eba7ec654ae78663ce41",
    "p384_64.c": "d3cf74220c7b4c2e33e8e225ac91abcf54616140379b3f528ae5f380c4aa5698",
}
OPERATIONS = {"mul", "square", "add", "sub", "opp", "to_montgomery", "from_montgomery"}


def extract(path):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != EXPECTED_SHA256[path.name]:
        raise SystemExit(f"{path} differs from Fiat-Crypto {REV}")
    source = data.decode("utf-8")
    first_function = source.index("/*\n * The function fiat_p384_addcarryx")
    parts = [f"/* Fiat-Crypto {REV}, fiat-c/src/{path.name}.\n"
             f" * Source SHA-256 {digest}\n"
             " * Selected functions, see LICENSE-MIT.\n */\n",
             source[:first_function]]
    for match in re.finditer(
        r"^/\*\n \* The function fiat_p384_(\w+).*?^}\n",
        source[first_function:], re.M | re.S
    ):
        name = match[1]
        if name in OPERATIONS or name.startswith(("addcarryx_", "subborrowx_", "mulx_", "cmovznz_")):
            parts.append(match[0] + "\n")
    return "".join(parts).rstrip() + "\n"


def main():
    src = pathlib.Path(sys.argv[1])
    out = pathlib.Path(__file__).resolve().parents[1] / "vendor" / "fiat"
    for width in (32, 64):
        name = f"p384_{width}"
        (out / f"{name}.inc").write_text(extract(src / f"{name}.c"), encoding="utf-8")


if __name__ == "__main__":
    main()

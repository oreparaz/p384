#!/usr/bin/env python3
"""Import the P-384/SHA-384 CAVP and Wycheproof P1363 test cases."""

import argparse
import json
import re
import zipfile
from pathlib import Path


def grouped(value):
    return ":".join(value[i:i + 8] for i in range(0, len(value), 8)) or "-"


def row(name, valid, msg, sig, key):
    return f"{name} {int(valid)} {grouped(msg)} {grouped(sig)} {grouped(key)}\n"


def fixed(value):
    return bytes.fromhex(value.zfill(96)).hex()


def import_nist(archive_path, output):
    with zipfile.ZipFile(archive_path) as archive:
        for suite in ("SigVer", "SigGen"):
            raw = archive.read(f"186-4ecdsatestvectors/{suite}.rsp").decode()
            section = raw.split("[P-384,SHA-384]", 1)[1].split("[", 1)[0]
            records = re.split(r"\n\s*\n", section.strip())
            if len(records) != 15:
                raise ValueError(f"unexpected {suite} record count")
            for idx, record in enumerate(records, 1):
                fields = dict(line.split(" = ", 1) for line in record.splitlines())
                valid = suite == "SigGen" or fields["Result"].startswith("P")
                sig = fixed(fields["R"]) + fixed(fields["S"])
                key = "04" + fixed(fields["Qx"]) + fixed(fields["Qy"])
                output.write(row(f"{suite}-{idx}", valid, fields["Msg"], sig, key))


def import_wycheproof(json_path, output):
    data = json.loads(json_path.read_text())
    for group in data["testGroups"]:
        if group["sha"] != "SHA-384" or group["publicKey"]["curve"] != "secp384r1":
            raise ValueError("unexpected curve or hash")
        key = group["publicKey"]["uncompressed"]
        for test in group["tests"]:
            if test["result"] not in ("valid", "invalid"):
                raise ValueError("unexpected Wycheproof result")
            output.write(row(f"tc{test['tcId']}", test["result"] == "valid",
                             test["msg"], test["sig"], key))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nist_zip", type=Path)
    parser.add_argument("wycheproof_json", type=Path)
    args = parser.parse_args()
    dest = Path(__file__).resolve().parents[1] / "vectors"
    for name, importer, source in (
        ("nist", import_nist, args.nist_zip),
        ("wycheproof", import_wycheproof, args.wycheproof_json),
    ):
        with (dest / f"{name}.txt").open("w") as output:
            output.write("# case valid message signature uncompressed-key\n")
            importer(source, output)


if __name__ == "__main__":
    main()

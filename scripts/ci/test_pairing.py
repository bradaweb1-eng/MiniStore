#!/usr/bin/env python3

import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
COMMON = ROOT / "Dependencies/minimuxer/Common"


def main():
    with tempfile.TemporaryDirectory(prefix="ministore-pairing-") as directory:
        build = Path(directory)
        subprocess.run([
            "swiftc", "-emit-library", "-emit-module", "-module-name", "MinimuxerCommon",
            "-emit-module-path", build / "MinimuxerCommon.swiftmodule",
            "-o", build / "libMinimuxerCommon.dylib",
            *(COMMON / f"{source}.swift" for source in (
                "ConcurrencyUtils", "MinimuxerConstants", "PairingFile", "PairingProtocol"
            )),
        ], check=True)
        test = build / "pairing-regressions"
        subprocess.run([
            "swiftc", "-I", build, "-L", build, "-lMinimuxerCommon",
            ROOT / "SideStore/Core/Pairing/PairingImport.swift",
            ROOT / "scripts/ci/pairing_regression.swift", "-o", test,
        ], check=True)
        subprocess.run([test], check=True, env={**os.environ, "DYLD_LIBRARY_PATH": directory})


if __name__ == "__main__":
    main()

"""Compare the locked RustCrypto portable AES backend with the normal QTN build.

Input is the local cargo test --no-run --message-format=json output for
qtn-mpc's signing_study target. Run in the same checkout and toolchain.
Only the temporary copy of the AES library uses the software backend.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main(log):
    deps = {}
    for line in log.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if row["reason"] != "compiler-artifact" or "cpufeatures@0.2" in row["package_id"]:
            continue
        for file in row["filenames"]:
            if file.endswith(".rlib"):
                deps[row["target"]["name"]] = (file, row["target"]["src_path"])

    def link(*names):
        return [item for name in names for item in ("--extern", f"{name}={deps[name][0]}")]

    native, src = deps["aes"]
    common = ["rustc", "-C", "opt-level=2", "-L", f"dependency={Path(native).parent}"]
    with tempfile.TemporaryDirectory(prefix="qtn-prss-test-") as tmp:
        soft = Path(tmp) / "libaes_portable.rlib"
        check = Path(tmp) / "interop"
        subprocess.run([
            *common, "--edition=2024", "--crate-type=lib", "--crate-name", "aes_portable",
            "--cfg", 'aes_backend="soft"', "--cfg", 'feature="zeroize"',
            *link("cipher", "cpubits", "cpufeatures", "zeroize"), src, "-o", soft,
        ], check=True)
        subprocess.run([
            *common, "--edition=2021", *link("rand", "rand_chacha", "zeroize", "qtn_core"),
            "--extern", f"aes={soft}", "--extern", f"aes_native={native}",
            HERE / "interop.rs", "-o", check,
        ], check=True)
        subprocess.run([check], check=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]))

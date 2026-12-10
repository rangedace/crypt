"""Build a distributable binary with local source paths remapped."""

import json
import os
from pathlib import Path
import subprocess
import sys

target, = sys.argv[1:]
roots = {
    Path.home(): "/build/home",
    Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")): "/cargo",
    Path.cwd(): "/src",
}
flags = []
prefixes = []
for root, replacement in roots.items():
    root = root.resolve()
    for prefix in dict.fromkeys((str(root), root.as_posix())):
        flags.append(f"--remap-path-prefix={prefix}={replacement}")
        prefixes.append(prefix)

# Cargo merges configuration arrays, preserving the target's CRT and CFG flags.
setting = f"target.{target}.rustflags={json.dumps(flags, ensure_ascii=False)}"
subprocess.run(
    ["cargo", "--config", setting, "build", "--release", "--locked", "--target", target,
     "--target-dir", "target"],
    check=True,
)
binary = "crypt.exe" if "windows" in target else "crypt"
binary_path = Path("target") / target / "release" / binary
data = binary_path.read_bytes()
for prefix in prefixes:
    if any(prefix.encode(enc) in data for enc in ("utf-8", "utf-16-le")):
        sys.exit(f"Release binary contains a local build path: {prefix}")

if target.endswith("windows-msvc"):
    pe = int.from_bytes(data[60:64], "little")
    flags_offset = pe + 24 + 70
    characteristics = int.from_bytes(data[flags_offset:flags_offset + 2], "little")
    if not characteristics & 0x4000:  # IMAGE_DLLCHARACTERISTICS_GUARD_CF
        sys.exit("Windows release binary is missing the Control Flow Guard flag")

subprocess.run([str(binary_path), "--version"], check=True)

"""Build the pinned Meson project entirely under Cargo's OUT_DIR."""

import hashlib
import os
from pathlib import Path
import subprocess

root = Path(os.environ["CARGO_MANIFEST_DIR"])
out = Path(os.environ["OUT_DIR"])
wraps = [Path("subprojects") / f"{name}.wrap" for name in ("faest-arch-opt", "pqov")]
# A new wrap needs a fresh subproject checkout for Meson to apply its patches.
config = hashlib.sha256()
for wrap in wraps:
    config.update((root / wrap).read_bytes())
# Meson caches compiler selection and flags on first setup.
for var in ("CC", "CXX", "CFLAGS", "CXXFLAGS"):
    config.update(os.environ.get(var, "").encode() + b"\0")
work = out / config.hexdigest()[:16]
src = work / "source"
build = work / "build"
(src / "subprojects").mkdir(parents=True, exist_ok=True)
for path in ["meson.build", "meson.options", "LICENSE", "src", "include", "subprojects/packagefiles", *wraps]:
    link = src / path
    if not link.is_symlink():
        link.symlink_to(root / path)

subprocess.run([
    "meson", "setup", str(build), str(src), "--buildtype=release", "-Dtests=false",
    "-Dbenchmarks=false", "-Dexamples=false", "-Dbundle_static=true",
], check=True)
subprocess.run(["meson", "compile", "-C", str(build), "-j", os.environ["NUM_JOBS"], "vole-mole"], check=True)
# The installed-form archive includes the private FAEST, XKCP, pqov and RNG objects.
lib = out / "lib"
lib.mkdir(exist_ok=True)
archive = lib / "libvole-mole.a"
archive.unlink(missing_ok=True)
archive.symlink_to(build / archive.name)

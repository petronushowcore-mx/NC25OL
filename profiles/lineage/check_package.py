"""Verify repository payload bytes and optional SDK checkouts."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath


MANIFEST = "SHA256SUMS"
NAME = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
ROW = re.compile(rb"([0-9a-f]{64})  ([A-Za-z0-9_./-]+)")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def check_path(relative):
    parts = relative.split("/")
    if not NAME.fullmatch(relative) or any(part in (".", "..") for part in parts) or ".git" in parts:
        raise ValueError(f"INVALID_PATH: {relative}")


def parse_manifest(data):
    if b"\r" in data or not data.endswith(b"\n"):
        raise ValueError("MANIFEST_LINE_ENDING")
    expected = {}
    folded = set()
    for row in data.split(b"\n")[:-1]:
        match = ROW.fullmatch(row)
        if match is None:
            raise ValueError("MANIFEST_ROW")
        digest, raw_name = match.groups()
        name = raw_name.decode("ascii")
        check_path(name)
        if name.casefold() in folded or name == MANIFEST:
            raise ValueError(f"MANIFEST_DUPLICATE_OR_SELF: {name}")
        expected[name] = digest.decode("ascii")
        folded.add(name.casefold())
    if not expected:
        raise ValueError("MANIFEST_EMPTY")
    return expected


def inventory(root):
    actual = set()
    for directory, subdirectories, filenames in os.walk(root, followlinks=False):
        parent = Path(directory)
        entries = [parent / name for name in (*subdirectories, *filenames)]
        for path in entries:
            if path.is_symlink() or not path.resolve().is_relative_to(root):
                raise ValueError(f"NONLOCAL_PATH: {path.relative_to(root).as_posix()}")
        if parent == root and ".git" in subdirectories:
            subdirectories.remove(".git")
        for name in filenames:
            relative = (parent / name).relative_to(root).as_posix()
            if relative not in (MANIFEST, ".git"):
                actual.add(relative)
    return actual


def verify(root):
    root = root.resolve(strict=True)
    manifest = root / MANIFEST
    if manifest.is_symlink():
        raise ValueError("MANIFEST_SYMLINK")
    data = manifest.read_bytes()
    expected = parse_manifest(data)
    actual = inventory(root)
    if set(expected) != actual:
        missing, extra = sorted(set(expected) - actual), sorted(actual - set(expected))
        raise ValueError(f"PAYLOAD_INVENTORY: missing={missing}, extra={extra}")
    for name, digest in expected.items():
        if sha256((root / PurePosixPath(name)).read_bytes()) != digest:
            raise ValueError(f"PAYLOAD_DIGEST: {name}")
    return {"files": len(expected), "manifest_sha256": sha256(data)}


def verify_dependencies(root, deps):
    pins = json.loads((root / "dependency-pins.json").read_bytes())
    deps = deps.resolve(strict=True)
    count = 0
    for dependency, spec in pins.items():
        check_path(dependency)
        for relative, expected in spec["files"].items():
            check_path(relative)
            path = deps / dependency / PurePosixPath(relative)
            if path.is_symlink() or not path.resolve(strict=True).is_relative_to(deps):
                raise ValueError(f"DEPENDENCY_NONLOCAL: {dependency}/{relative}")
            if sha256(path.read_bytes()) != expected:
                raise ValueError(f"DEPENDENCY_DIGEST: {dependency}/{relative}")
            count += 1
    return count


def verify_pins(root):
    """The two pin files name the same files and digests, and inside a Ledger package they match its manifest.

    The loader reads ledger_profile/dependency-pins.json and --deps reads dependency-pins.json, so the two
    must agree. Inside the Ledger package the profile takes the SDK from the package, and a pin that differs
    from the package manifest would hold a separate copy of the profile to other bytes than these.
    """
    outer = json.loads((root / "dependency-pins.json").read_bytes())
    inner = json.loads((root / "ledger_profile" / "dependency-pins.json").read_bytes())
    modules = inner["nc25ol"]["modules"].values()
    sdk = {spec["file"]: spec["sha256"] for spec in modules}
    coura = {inner["coura"]["file"]: inner["coura"]["sha256"]}
    # The loader reads the digest of each module, so a file two modules name could carry two of them.
    if (len(sdk) != len(modules) or outer["nc25ol"]["files"] != sdk or outer["coura"]["files"] != coura
            or outer["coura"]["commit"] != inner["coura"]["commit"]
            or outer["nc25ol"]["release"] != inner["nc25ol"]["tag"]):
        raise ValueError("PINS_DISAGREE")
    if len(root.parents) > 1 and (root.parents[1] / "PACKAGE-MANIFEST.json").is_file():
        package = root.parents[1]
        files = json.loads((package / "PACKAGE-MANIFEST.json").read_bytes())["files"]
        digests = {entry["path"]: entry["sha256"].lower() for entry in files}
        if (root / "check_package.py").relative_to(package).as_posix() in digests:
            stale = sorted(path for path, digest in sdk.items() if digests.get(path) != digest)
            if stale:
                raise ValueError(f"PINS_DISAGREE_WITH_PACKAGE: {', '.join(stale)}")
    return len(sdk) + len(coura)


def verify_imports(root):
    modules = ("lineage", "lineage_switch_demo", "lineage_task_demo", "runner_readiness",
               "ledger_profile.lineage_profile")
    importer = """
import importlib
import sys
from pathlib import Path
for name in sys.argv[1:]:
    module = importlib.import_module(name)
    if not Path(module.__file__).resolve().is_relative_to(Path.cwd()):
        raise ValueError(name)
"""
    result = subprocess.run([sys.executable, "-B", "-E", "-c", importer, *modules], cwd=root,
                            capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise ValueError(f"IMPORT_FAILED: {result.stderr.strip()}")
    return len(modules)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--deps", type=Path, help="Directory containing nc25ol and coura checkouts")
    parser.add_argument("--imports", action="store_true", help="Import the verified package modules")
    args = parser.parse_args()
    try:
        result = verify(args.root)
        result["pin_files"] = verify_pins(args.root.resolve(strict=True))
        if args.deps:
            result["dependency_files"] = verify_dependencies(args.root, args.deps)
        if args.imports:
            result["imports"] = verify_imports(args.root.resolve(strict=True))
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps({"status": "PASS", **result}, sort_keys=True))


if __name__ == "__main__":
    main()

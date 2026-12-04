import argparse
import sys
import tomllib
from pathlib import Path

def verify_lock(pyproject_path: Path, lock_path: Path) -> int:
    try:
        with open(pyproject_path, "rb") as f:
            pyproject = tomllib.load(f)
    except Exception as e:
        sys.stderr.write(f"error loading {pyproject_path}: {e}\n")
        return 2

    try:
        with open(lock_path, "rb") as f:
            uv_lock = tomllib.load(f)
    except Exception as e:
        sys.stderr.write(f"error loading {lock_path}: {e}\n")
        return 2

    deps = pyproject.get("project", {}).get("dependencies", [])
    test_deps = pyproject.get("project", {}).get("optional-dependencies", {}).get("test", [])

    expected_pins = {}
    for dep in deps + test_deps:
        if "==" in dep:
            name, version = dep.split("==")
            expected_pins[name] = version

    lock_packages = {pkg["name"].lower(): pkg["version"] for pkg in uv_lock.get("package", [])}

    for name, expected_version in expected_pins.items():
        lookup_name = name.lower()
        if lookup_name not in lock_packages:
            sys.stderr.write(f"lock-contract: missing package {name}\n")
            return 2
        locked_version = lock_packages[lookup_name]
        if locked_version != expected_version:
            sys.stderr.write(f"lock-contract: version mismatch {name} expected={expected_version} locked={locked_version}\n")
            return 2

    return len(expected_pins)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pyproject", default="pyproject.toml")
    parser.add_argument("--lock", default="uv.lock")
    args = parser.parse_args()

    result = verify_lock(Path(args.pyproject), Path(args.lock))
    if result == 2:
        sys.exit(2)
    print(f"lock-contract: OK ({result} direct pins)")
    sys.exit(0)

if __name__ == "__main__":
    main()

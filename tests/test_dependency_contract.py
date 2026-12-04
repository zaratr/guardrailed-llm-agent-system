import sys
import subprocess
import tomllib
import shutil
import urllib.parse
from pathlib import Path
import importlib.util

from tests.support.contract_fixtures import REPO_ROOT, clean_env

def get_verify_lock():
    spec = importlib.util.spec_from_file_location("verify_lock_script", REPO_ROOT / "scripts" / "verify_lock.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.verify_lock

def test_direct_pins_and_lock_match(capsys):
    with open(REPO_ROOT / "pyproject.toml", "rb") as f:
        pyproject = tomllib.load(f)
    
    with open(REPO_ROOT / "uv.lock", "rb") as f:
        uv_lock = tomllib.load(f)

    deps = pyproject.get("project", {}).get("dependencies", [])
    expected_deps = {
        "fastapi": "0.141.1",
        "httpx": "0.28.1",
        "nemoguardrails": "0.23.0",
        "PyYAML": "6.0.3",
        "uvicorn": "0.52.4"
    }
    
    actual_deps = {}
    for dep in deps:
        if "==" in dep:
            name, version = dep.split("==")
            actual_deps[name] = version
    
    assert actual_deps == expected_deps

    test_deps = pyproject.get("project", {}).get("optional-dependencies", {}).get("test", [])
    actual_test_deps = {}
    for dep in test_deps:
        if "==" in dep:
            name, version = dep.split("==")
            actual_test_deps[name] = version

    assert actual_test_deps == {"pytest": "9.1.1"}
    assert pyproject.get("project", {}).get("requires-python") == ">=3.11,<3.12"

    lock_packages = {pkg["name"].lower(): pkg["version"] for pkg in uv_lock.get("package", [])}
    
    for name, version in expected_deps.items():
        lookup = name.lower()
        assert lookup in lock_packages
        assert lock_packages[lookup] == version
        
    for name, version in actual_test_deps.items():
        lookup = name.lower()
        assert lookup in lock_packages
        assert lock_packages[lookup] == version

    # Direct function call as required
    verify_lock = get_verify_lock()
    result_code = verify_lock(REPO_ROOT / "pyproject.toml", REPO_ROOT / "uv.lock")
    assert result_code == 6
    
    # Subprocess check as required
    result = subprocess.run(
        [sys.executable, "scripts/verify_lock.py"],
        cwd=str(REPO_ROOT),
        env=clean_env(),
        text=True,
        encoding="utf-8",
        errors="strict",
        capture_output=True,
        shell=False,
        check=False,
        timeout=30
    )
    assert result.returncode == 0
    assert result.stdout == "lock-contract: OK (6 direct pins)\n"
    assert result.stderr == ""


def test_lock_verifier_rejects_mismatch(tmp_path):
    copied_pyproject = tmp_path / "pyproject.toml"
    copied_lock = tmp_path / "uv.lock"
    
    orig_pyproject = REPO_ROOT / "pyproject.toml"
    orig_lock = REPO_ROOT / "uv.lock"

    orig_pyproject_bytes = orig_pyproject.read_bytes()
    orig_lock_bytes = orig_lock.read_bytes()
    
    orig_pyproject_mtime = orig_pyproject.stat().st_mtime
    orig_lock_mtime = orig_lock.stat().st_mtime

    shutil.copy2(orig_pyproject, copied_pyproject)
    shutil.copy2(orig_lock, copied_lock)
    
    with open(copied_pyproject, "rb") as f:
        data = tomllib.load(f)
        
    deps = data["project"]["dependencies"]
    new_deps = [d if not d.startswith("fastapi==") else "fastapi==0.0.1" for d in deps]
    data["project"]["dependencies"] = new_deps
    
    # string replace
    content = orig_pyproject_bytes.decode("utf-8")
    content = content.replace('fastapi==0.141.1', 'fastapi==0.0.1')
    
    with open(copied_pyproject, "w", encoding="utf-8") as f:
        f.write(content)

    result = subprocess.run(
        [sys.executable, "scripts/verify_lock.py", "--pyproject", str(copied_pyproject), "--lock", str(copied_lock)],
        cwd=str(REPO_ROOT),
        env=clean_env(),
        text=True,
        encoding="utf-8",
        errors="strict",
        capture_output=True,
        shell=False,
        check=False,
        timeout=30
    )
    
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == "lock-contract: version mismatch fastapi expected=0.0.1 locked=0.141.1\n"
    
    assert orig_pyproject.read_bytes() == orig_pyproject_bytes
    assert orig_lock.read_bytes() == orig_lock_bytes
    
    assert orig_pyproject.stat().st_mtime == orig_pyproject_mtime
    assert orig_lock.stat().st_mtime == orig_lock_mtime


def test_env_example_matches_exact_nonsecret_defaults():
    env_example = REPO_ROOT / ".env.example"
    bytes_content = env_example.read_bytes()
    expected = b"GUARDRAIL_BACKEND=policy\nPOLICY_PATH=policies/default.yaml\nNEMO_CONFIG_PATH=config/rails\nOLLAMA_BASE_URL=http://127.0.0.1:11434\nOLLAMA_MODEL=llama3.2:1b\n"
    assert bytes_content == expected
    
    for key in ("TOKEN", "PASSWORD", "SECRET", "API_KEY"):
        assert key not in bytes_content.decode("utf-8")
        
    lines = bytes_content.decode("utf-8").splitlines()
    for line in lines:
        if "=" in line:
            key, val = line.split("=", 1)
            if "://" in val:
                parsed = urllib.parse.urlparse(val)
                assert parsed.username is None
                assert parsed.password is None

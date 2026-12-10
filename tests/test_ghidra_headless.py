"""scripts/ghidra-headless: the prefs guard (no Ghidra is ever started; a stub stands in)."""
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WRAPPER = ROOT / "scripts" / "ghidra-headless"


def _prefs(cfg: Path, text: str) -> Path:
    (cfg / "ghidra_12.3_DEV").mkdir(parents=True, exist_ok=True)
    (cfg / "ghidra_12.3_DEV" / "preferences").write_text(text)
    return cfg


def _check(cfg: Path):
    return subprocess.run([str(WRAPPER), "--check-prefs", str(cfg)], capture_output=True,
                          text=True, timeout=60)


def test_check_prefs_clean_dir_exit_0(tmp_path):
    cfg = _prefs(tmp_path / "cfg", "#User Preferences\nFID.INACTIVE=\nFID.USER.ADDED=\n")
    r = _check(cfg)
    assert r.returncode == 0 and r.stdout == "" and r.stderr == "", (r.stdout, r.stderr)
    assert _check(tmp_path / "none").returncode == 0  # no prefs at all is clean


def test_check_prefs_reports_user_fidb_exit_1(tmp_path):
    cfg = _prefs(tmp_path / "cfg", "FID.USER.ADDED=/x.fidb\n")
    r = _check(cfg)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert "preferences: FID.USER.ADDED=/x.fidb" in r.stderr, r.stderr


def test_check_prefs_blank_value_is_clean(tmp_path):
    for text in ("FID.USER.ADDED=  ;  \n", "#FID.USER.ADDED=/x.fidb\nFID.USER.ADDED=\n",
                 "\t!FID.USER.ADDED=/x.fidb\n", "FID.INACTIVE=/x.fidb\nFID.USER.ADDED=\n"):
        r = _check(_prefs(tmp_path / "cfg", text))
        assert r.returncode == 0, (text, r.stderr)
    for text in ("FID.USER.ADDED = /x.fidb\n", "FID.USER.ADDED:/x.fidb;/y.fidb\n",
                 "  FID.USER.ADDED=/x/a#b.fidb\n"):
        assert _check(_prefs(tmp_path / "cfg", text)).returncode == 1, text


def test_check_prefs_cases_from_round1_build(tmp_path):
    """The cases of round 3's fid_prefs_check test (87e9ced tests/test_round1_build.py),
    against --check-prefs: a space-indented comment and an unrelated key are clean; a file
    with no trailing newline and a tab-indented key refuse; any version directory counts."""
    for i, text in enumerate(("  # FID.USER.ADDED=/x.fidb\n", "OTHER=1\n")):
        r = _check(_prefs(tmp_path / f"ok{i}", text))
        assert r.returncode == 0 and r.stderr == "", (text, r.stderr)
    for i, text in enumerate(("FID.INACTIVE=\nFID.USER.ADDED=/x.fidb",  # no trailing newline
                              "\tFID.USER.ADDED=/x.fidb\n")):        # tab-indented key
        r = _check(_prefs(tmp_path / f"bad{i}", text))
        assert r.returncode == 1, (text, r.stderr)
        assert "FID.USER.ADDED" in r.stderr and "preferences" in r.stderr, r.stderr
    # multi-version config dir: a hit in any version's preferences refuses
    cfg = tmp_path / "two"
    (cfg / "ghidra_12.2_PUBLIC").mkdir(parents=True)
    (cfg / "ghidra_12.2_PUBLIC" / "preferences").write_text("FID.USER.ADDED=\n")
    _prefs(cfg, "FID.USER.ADDED=/x.fidb\n")
    r = _check(cfg)
    assert r.returncode == 1 and "ghidra_12.3_DEV/preferences" in r.stderr, r.stderr
    assert "ghidra_12.2_PUBLIC" not in r.stderr, r.stderr
    # and the clean one alone passes
    (cfg / "ghidra_12.3_DEV" / "preferences").write_text("FID.USER.ADDED=\n")
    assert _check(cfg).returncode == 0


def test_headless_refuses_user_fidb(tmp_path):
    """A copy of the wrapper in a scratch tree (so its settings dir is scratch) refuses with
    exit 3 before launching: the stub analyzeHeadless would write a marker."""
    (tmp_path / "scripts").mkdir()
    wrapper = tmp_path / "scripts" / "ghidra-headless"
    shutil.copy(WRAPPER, wrapper)
    stub = tmp_path / "ghidra" / "support"
    stub.mkdir(parents=True)
    marker = tmp_path / "ran.marker"
    (stub / "analyzeHeadless").write_text(f"#!/usr/bin/env bash\ntouch '{marker}'\n")
    (stub / "analyzeHeadless").chmod(0o755)
    env = {"PATH": "/usr/bin:/bin", "TPFIDB_GHIDRA": str(tmp_path / "ghidra"),
           "TMPDIR": str(tmp_path / "tmp")}
    cfg = _prefs(tmp_path / "local" / "ghidra-home" / ".config" / "ghidra",
                 "FID.USER.ADDED=/x.fidb\n")
    r = subprocess.run([str(wrapper), "proj", "name"], capture_output=True, text=True,
                       timeout=60, env=env)
    assert r.returncode == 3, (r.stdout, r.stderr)
    assert "REFUSED" in r.stderr and "preferences" in r.stderr, r.stderr
    assert not marker.exists()
    # blanked: the same invocation reaches the stub
    (cfg / "ghidra_12.3_DEV" / "preferences").write_text("FID.USER.ADDED=\n")
    r = subprocess.run([str(wrapper), "proj", "name"], capture_output=True, text=True,
                       timeout=60, env=env)
    assert r.returncode == 0 and marker.exists(), (r.stdout, r.stderr)

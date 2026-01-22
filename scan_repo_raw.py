import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

# import your scanner core
try:
    from scanner_core import scan_dir
except Exception as e:
    raise SystemExit("Could not import scanner_core.py. Run from project root.") from e


def make_clone_url(repo_arg: str) -> str:
    """Handle owner/repo or full URL."""
    if repo_arg.startswith("http://") or repo_arg.startswith("https://"):
        return repo_arg
    if repo_arg.startswith("git@"):
        parts = repo_arg.split(":", 1)
        host = parts[0].split("@")[1]
        path = parts[1]
        return f"https://{host}/{path}"
    if "/" in repo_arg:
        return f"https://github.com/{repo_arg}.git"
    raise ValueError("Invalid repo format. Use owner/repo or full https URL.")


def shallow_clone(clone_url: str, dest: Path, depth: int = 1, timeout: int = 300):
    cmd = ["git", "clone", "--depth", str(depth), clone_url, str(dest)]
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
    return p.returncode == 0, p.stdout


def scan_repo(repo_arg: str, out_path: str):
    clone_url = make_clone_url(repo_arg)
    tmp_root = Path(tempfile.mkdtemp(prefix="scan_raw_"))
    dest = tmp_root / "repo"

    try:
        ok, out = shallow_clone(clone_url, dest)
        if not ok:
            raise RuntimeError("git clone failed:\n" + out)

        findings = scan_dir(dest)

        # attach repo and normalize paths
        for f in findings:
            f["repo"] = repo_arg
            if "path" in f:
                f["path"] = str(Path(f["path"]).resolve())

        report = {
            "repo": repo_arg,
            "findings_count": len(findings),
            "findings": findings
        }

        Path(out_path).write_text(json.dumps(report, indent=2), encoding="utf8")
        print(f"[DONE] Raw scan complete. Written to {out_path}")

    finally:
        try:
            shutil.rmtree(tmp_root)
        except:
            pass


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--repo", help="owner/repo", required=False)
    p.add_argument("--repo-url", help="full repo URL", required=False)
    p.add_argument("--out", help="output JSON file", required=True)

    args = p.parse_args()

    repo_arg = args.repo or args.repo_url
    if not repo_arg:
        p.error("Provide either --repo or --repo-url")

    scan_repo(repo_arg, args.out)


if __name__ == "__main__":
    main()

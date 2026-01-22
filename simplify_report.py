import argparse
import json
import re
from pathlib import Path
from collections import defaultdict

def load_report(path):
    with open(path, "r", encoding="utf8") as fh:
        return json.load(fh)

def is_git_path(p: str) -> bool:
    if not p:
        return False
    s = p.replace("\\", "/").lower()
    return "/.git/" in s or s.endswith("/.git") or s.endswith(".git")

def basic_candidate_filter(candidate: str, pattern: str) -> bool:
    if not candidate:
        return False
    cand = candidate.strip()

    # Minimum length for generic candidates (real keys are usually not tiny)
    if len(cand) < 12:
        return False

    # Real secrets usually have both letters and digits OR are long hex
    has_letter = bool(re.search(r"[A-Za-z]", cand))
    has_digit = bool(re.search(r"[0-9]", cand))
    is_long_hex = bool(re.fullmatch(r"[0-9A-Fa-f]{24,}", cand))

    if not ((has_letter and has_digit) or is_long_hex):
        return False

    # Ignore plain hostnames (api.weatherapi.com, images.pexels.com, etc.)
    if re.fullmatch(r"[a-z0-9\-\.]+\.[a-z]{2,}", cand.lower()):
        return False

    # Ignore typical dotted identifiers (js.configs.recommended, data1.error.message)
    if "." in cand:
        # identifier.identifier[.identifier...]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+", cand):
            return False

    # Ignore obvious package/version names like "eslint-visitor-keys-4.2.1"
    if re.fullmatch(r"[a-z0-9\-_\.@]+-[0-9]+\.[0-9]+(\.[0-9]+)?", cand.lower()):
        return False

    # For URL query param keys and High Hex Tokens we are a bit more lenient
    if pattern in ("URL query param (key)", "High Hex Token"):
        return True

    return True

def simple_report(data, include_git=False):
    findings = data.get("findings", [])
    by_file = defaultdict(list)

    for f in findings:
        path = f.get("path") or f.get("file") or "<unknown>"
        if not include_git and is_git_path(path):
            continue

        cand = f.get("candidate") or ""
        pattern = f.get("pattern") or ""

        if not basic_candidate_filter(cand, pattern):
            continue

        by_file[path].append(f)

    # Header
    print("------------------------------------------------")
    print(f"Scanning repo: {data.get('repo')}")
    print("------------------------------------------------")

    total_filtered = sum(len(v) for v in by_file.values())
    if total_filtered == 0:
        print("[OK] No high-confidence secrets found (after filtering).")
    else:
        for path, items in by_file.items():
            for f in items:
                pat = f.get("pattern", "Unknown")
                line = f.get("line", "?")
                cand = f.get("candidate", "<no candidate>")
                line_text = (f.get("line_text") or "").strip()
                print(f"[ALERT] Possible {pat} found in {Path(path).name} (line {line})")
                print(f"  → Candidate (original): {cand}")
                if line_text:
                    print(f"  → Line text: {line_text}")
                print()

    total_findings = len(findings)
    git_findings = sum(1 for f in findings if is_git_path(f.get("path","")))

    print("------------------------------------------------")
    print("Summary:")
    print("---------")
    print(f"Total raw findings in report: {total_findings}")
    print(f"High-confidence findings after filtering: {total_filtered}")
    print(f"Findings inside .git/ (always ignored here): {git_findings}")
    status = "Exposure Detected" if total_filtered > 0 else "No high-confidence exposure"
    print(f"Status: {status}")
    print("------------------------------------------------\n")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("input", help="scanner JSON report file (from scan_repo_raw.py)")
    p.add_argument("--include-git", action="store_true",
                help="(optional) include .git findings (not recommended)")
    args = p.parse_args()
    data = load_report(args.input)
    simple_report(data, include_git=args.include_git)

if __name__ == "__main__":
    main()

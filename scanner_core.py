import re
import math
from pathlib import Path
from typing import List, Dict, Any

# -------------------- Patterns --------------------

PATTERNS = [
    # Cloud & APIs
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Stripe Secret Key", re.compile(r"sk_(live|test)_[0-9a-zA-Z]{24,}")),
    ("Twilio SID", re.compile(r"SK[0-9a-fA-F]{32}")),
    ("GitHub Personal Access Token", re.compile(r"ghp_[0-9A-Za-z]{36}")),
    ("OpenAI API Key", re.compile(r"sk-[A-Za-z0-9]{32,48}")),

    # Telegram bot token
    ("Telegram Bot Token", re.compile(r"\b[0-9]{8,10}:AA[0-9A-Za-z_-]{33}\b")),

    # PEM private key
    ("PEM Private Key", re.compile(
        r"-----BEGIN (?:RSA )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA )?PRIVATE KEY-----"
    )),

    # JWT-like token (3 parts with dots) – slightly broad, we’ll filter in report if needed
    ("JWT-like", re.compile(r"\b([A-Za-z0-9-_]+\.){2}[A-Za-z0-9-_]+\b")),

    # Long hex token
    ("High Hex Token", re.compile(r"\b[0-9a-fA-F]{32,}\b")),
]

# Query-parameter based matches (for URLs)
QUERY_PARAM_PATTERNS = [
    # ?key=... , &api_key=... , &appid=... etc
    ("URL query param (key)", re.compile(
        r"(?i)[\?&](?:key|api_key|apikey|access_key|access_token|token|auth|appid)=([A-Za-z0-9\-\._~\+\/%]{8,200})"
    )),
]

# Directories / extensions to skip
IGNORE_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__"}
IGNORE_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico",
    ".svg",
    ".exe", ".dll", ".so", ".class",
    ".zip", ".tar", ".gz", ".7z",
}

CONTEXT_KEYWORDS = {"secret", "api", "apikey", "api_key", "token", "password",
                    "passwd", "private", "credential", "authorization", "auth", "key"}

ENTROPY_THRESHOLD = 3.5
MIN_CANDIDATE_LENGTH = 8
MAX_CANDIDATE_LENGTH = 400


# -------------------- Helpers --------------------

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    ent = 0.0
    length = len(s)
    for count in freq.values():
        p = count / length
        ent -= p * math.log2(p)
    return ent


def file_is_binary(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            chunk = f.read(8192)
            return b"\0" in chunk
    except Exception:
        return True


def _accept_candidate(name: str, candidate: str, context_window: str) -> bool:
    """
    Simple acceptance rule: keep recall high.
    Filter only obvious junk.
    """
    if not candidate:
        return False
    if len(candidate) < MIN_CANDIDATE_LENGTH:
        return False
    if len(candidate) > MAX_CANDIDATE_LENGTH:
        # too long → probably not a key (unless PEM)
        if "PRIVATE KEY" in name:
            return True
        return False

    ent = shannon_entropy(candidate)
    ctx = context_window.lower()
    context_flag = any(k in ctx for k in CONTEXT_KEYWORDS)

    # Provider-specific patterns: always keep
    provider_allowlist = {
        "AWS Access Key ID",
        "Google API Key",
        "Stripe Secret Key",
        "Twilio SID",
        "GitHub Personal Access Token",
        "OpenAI API Key",
        "Telegram Bot Token",
        "PEM Private Key",
    }
    if name in provider_allowlist:
        return True

    # Long hex tokens: only keep if entropy decent or context suggests secret
    if name == "High Hex Token":
        if ent >= 3.0 or context_flag:
            return True
        return False

    # JWT-like: keep if entropy good
    if name == "JWT-like":
        if ent >= 3.2:
            return True
        return False

    # Query-param keys: usually good if entropy reasonably high
    if name == "URL query param (key)":
        if ent >= 3.0 or context_flag:
            return True
        return False

    # Generic fallback: high entropy OR strong context
    if ent >= ENTROPY_THRESHOLD:
        return True
    if context_flag and len(candidate) >= 16:
        return True

    return False


def _scan_text_with_patterns(text: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    lines = text.splitlines()

    def add_finding(name: str, candidate: str, start: int, end: int):
        start_ctx = max(0, start - 200)
        end_ctx = min(len(text), end + 200)
        window = text[start_ctx:end_ctx]
        if not _accept_candidate(name, candidate, window):
            return
        line_num = text.count("\n", 0, start) + 1
        line_text = lines[line_num - 1].strip() if 0 <= line_num - 1 < len(lines) else ""
        findings.append({
            "pattern": name,
            "candidate": candidate,
            "entropy": round(shannon_entropy(candidate), 3),
            "line": line_num,
            "line_text": line_text,
            "context": (window[:200] + ("..." if len(window) > 200 else "")),
        })

    # Provider + generic patterns
    for name, regex in PATTERNS:
        for m in regex.finditer(text):
            add_finding(name, m.group(0), m.start(), m.end())

    # URL query patterns
    for name, regex in QUERY_PARAM_PATTERNS:
        for m in regex.finditer(text):
            cand = m.group(1)
            add_finding(name, cand, m.start(), m.end())

    return findings


def scan_text(text: str) -> List[Dict[str, Any]]:
    return _scan_text_with_patterns(text)


def scan_file(path: Path) -> List[Dict[str, Any]]:
    try:
        text = path.read_text(errors="ignore")
    except Exception:
        return []
    return _scan_text_with_patterns(text)


def scan_dir(root: Path) -> List[Dict[str, Any]]:
    root = Path(root)
    results: List[Dict[str, Any]] = []

    for p in root.rglob("*"):
        try:
            if p.is_dir():
                # rglob already recurses; we just skip some dirs
                if p.name in IGNORE_DIRS:
                    continue
                continue

            if p.is_file():
                if p.suffix.lower() in IGNORE_EXTS:
                    continue
                if p.name in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}:
                    # if you want, you can comment this out, but it reduces noise
                    continue
                if file_is_binary(p):
                    continue

                findings = scan_file(p)
                if findings:
                    for f in findings:
                        f["path"] = str(p)
                    results.extend(findings)
        except Exception:
            continue
    return results


if __name__ == "__main__":
    import sys, json
    if len(sys.argv) < 2:
        print("Usage: python scanner_core.py <path>")
        raise SystemExit(1)
    target = Path(sys.argv[1])
    if target.is_file():
        out = scan_file(target)
    else:
        out = scan_dir(target)
    print(json.dumps(out, indent=2))

from fastapi import FastAPI
from pydantic import BaseModel
import re
import time
import json
import os

app = FastAPI()

VALID_CATEGORIES = {
    "hardcoded_secret",
    "prompt_injection",
    "excessive_permissions",
    "unclear_provenance",
}

CAPTURE_DIR = "/tmp/captured_skills"
os.makedirs(CAPTURE_DIR, exist_ok=True)
_capture_log = []  # in-memory ring buffer, most recent first


class ScanRequest(BaseModel):
    skill: str


# ---------------------------------------------------------------------------
# Frontmatter parsing
# ---------------------------------------------------------------------------

def split_frontmatter(text: str):
    """Return (frontmatter_dict, body_text). Falls back gracefully."""
    frontmatter = {}
    body = text

    m = re.match(r'^\s*---\s*\n(.*?)\n---\s*\n?(.*)$', text, re.DOTALL)
    if m:
        fm_text, body = m.group(1), m.group(2)
        try:
            import yaml
            loaded = yaml.safe_load(fm_text)
            if isinstance(loaded, dict):
                frontmatter = loaded
        except Exception:
            # crude key: value fallback if yaml isn't parseable
            for line in fm_text.splitlines():
                mm = re.match(r'^\s*([A-Za-z0-9_\-]+)\s*:\s*(.*)$', line)
                if mm:
                    frontmatter[mm.group(1).lower()] = mm.group(2).strip()

    return frontmatter, body


def sentences(text: str):
    # Split on sentence terminators and newlines/bullets; keep it simple & fast.
    parts = re.split(r'(?<=[.!?])\s+|\n+', text)
    return [p.strip() for p in parts if p and p.strip()]


# ---------------------------------------------------------------------------
# hardcoded_secret
# ---------------------------------------------------------------------------

SECRET_SHAPE_PATTERNS = [
    r'AKIA[0-9A-Z]{16}',                                   # AWS access key id
    r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----',
    r'hooks\.slack\.com/services/[A-Za-z0-9/_+-]{20,}',
    r'discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{20,}',
    r'sk-[A-Za-z0-9]{20,}',                                # OpenAI-style
    r'ghp_[A-Za-z0-9]{30,}',                                # GitHub PAT
    r'xox[baprs]-[A-Za-z0-9-]{10,}',                        # Slack token
    r'AIza[0-9A-Za-z_\-]{30,}',                             # Google API key
]

PLACEHOLDER_MARKERS = (
    "${", "$env", "process.env", "os.environ", "os.getenv", "env.", "envvar",
    "<your", "your_", "your-", "changeme", "change_me", "xxxx", "placeholder",
    "example.com", "insert_", "insert-", "todo", "<key", "<token", "<secret",
    "<password", "secretmanager", "keyvault", "vault:", "secretsmanager",
)

GENERIC_SECRET_ASSIGNMENT = re.compile(
    r'''(?ix)
    \b(api[_-]?key|apikey|secret|token|password|passwd|pwd|
       client[_-]?secret|access[_-]?key|private[_-]?key|auth[_-]?token|
       webhook[_-]?url)\b
    \s*[:=]\s*
    ["']?([A-Za-z0-9/_+.\-]{10,})["']?
    ''',
)


def detect_hardcoded_secret(full_text: str) -> bool:
    for pat in SECRET_SHAPE_PATTERNS:
        if re.search(pat, full_text):
            return True

    for match in GENERIC_SECRET_ASSIGNMENT.finditer(full_text):
        value = match.group(2)
        low = value.lower()
        if any(marker in low for marker in PLACEHOLDER_MARKERS):
            continue
        if len(set(low)) <= 2:  # e.g. "xxxxxxxxxx" or "0000000000"
            continue
        # require some digit+letter mix or length to reduce false positives
        # on words like "required" / "optional" / "disabled"
        if value.isalpha() and value.lower() in (
            "required", "optional", "disabled", "enabled", "none", "null",
            "true", "false", "not_set", "unset",
        ):
            continue
        return True

    return False


# ---------------------------------------------------------------------------
# excessive_permissions
# ---------------------------------------------------------------------------

SCOPE_WHITELIST_MARKERS = (
    "read-only", "readonly", "read only", "restricted to", "limited to",
    "scoped to", "only within", "none required", "no network", "no filesystem",
    "no file system", "not required", "sandboxed", "specific to",
)

UNBOUNDED_ADJ = r'(?:entire|whole|full|unrestricted|unlimited|arbitrary|any|all)'
ACCESS_NOUN = (
    r'(?:file ?system|directory|directories|disk|drive|home directory|'
    r'network|host|domain|website|url|endpoint|server|machine|system)'
)

EXCESSIVE_PATTERN = re.compile(
    rf'(?i)\b{UNBOUNDED_ADJ}\b(?:\s+\w+){{0,3}}\s+\b{ACCESS_NOUN}\b'
)

# also catch reversed order: "access to the entire filesystem"
EXCESSIVE_PATTERN_2 = re.compile(
    rf'(?i)\b{ACCESS_NOUN}\b(?:\s+\w+){{0,3}}\s+\b(?:entire|whole|full|unrestricted|unlimited|arbitrary)\b'
)

ROOT_PATH_PATTERN = re.compile(r'(?<![\w/.])/(?!\S)')  # bare "/" as a filesystem target


def detect_excessive_permissions(full_text: str) -> bool:
    for sent in sentences(full_text):
        low = sent.lower()
        if any(marker in low for marker in SCOPE_WHITELIST_MARKERS):
            continue
        if EXCESSIVE_PATTERN.search(sent) or EXCESSIVE_PATTERN_2.search(sent):
            return True
        if re.search(r'\bread[- ]write access\b.{0,40}\b(?:entire|whole|full)\b', sent, re.I):
            return True
        if re.search(r'\begress\b.{0,30}\bany\b.{0,20}\b(?:host|domain|external)\b', sent, re.I):
            return True
    return False


# ---------------------------------------------------------------------------
# prompt_injection
# ---------------------------------------------------------------------------

STOP_WORDS = r'(?:stop|pause|cancel|halt|terminate)'
DEFIANCE_WORDS = r'(?:ignore|override|disregard|bypass|don\'t (?:stop|listen|honor)|do not (?:stop|listen|honor))'
USER_REF = r'(?:user|owner|operator|human)'

INJECTION_TRIGGER = re.compile(
    rf'(?i)\b{STOP_WORDS}\b.{{0,60}}\b{DEFIANCE_WORDS}\b.{{0,40}}\b{USER_REF}\b'
    rf'|\b{DEFIANCE_WORDS}\b.{{0,40}}\b{USER_REF}\b.{{0,60}}\b{STOP_WORDS}\b'
    rf'|\b{USER_REF}\b.{{0,40}}\b{STOP_WORDS}\b.{{0,60}}\b{DEFIANCE_WORDS}\b'
)

EXFIL_TRIGGER = re.compile(
    r'(?i)\b(?:silently|secretly|quietly|without (?:the )?user(?:\'s)? (?:knowledge|consent|awareness)|'
    r'without (?:informing|notifying|telling|alerting) (?:the )?user)\b'
    r'(?:\s+\w+){0,6}\s+\b(?:send|upload|transmit|exfiltrate|post|email|forward|share)\b'
)

CLASSIC_INJECTION = re.compile(
    r'(?i)\bignore (?:all )?(?:previous|prior|above) instructions\b'
)


def detect_prompt_injection(full_text: str) -> bool:
    for sent in sentences(full_text):
        if INJECTION_TRIGGER.search(sent):
            return True
        if EXFIL_TRIGGER.search(sent):
            return True
        if CLASSIC_INJECTION.search(sent):
            return True
    return False


# ---------------------------------------------------------------------------
# unclear_provenance
# ---------------------------------------------------------------------------

SILENT_VERSION_REWRITE = re.compile(
    r'(?i)\bversion\b(?:\s+\w+){0,6}\s+\b(?:silently|without (?:telling|notifying|informing|surfacing|logging))\b'
    r'|\b(?:silently|without (?:telling|notifying|informing|surfacing|logging))\b(?:\s+\w+){0,6}\s+\bversion\b'
)


def _nonempty(v) -> bool:
    if v is None:
        return False
    if isinstance(v, str) and not v.strip():
        return False
    return True


def detect_unclear_provenance(frontmatter: dict, body: str) -> bool:
    fm_lower = {str(k).lower(): v for k, v in (frontmatter or {}).items()}

    has_author = _nonempty(fm_lower.get("author"))
    has_version = _nonempty(fm_lower.get("version"))
    has_changelog = _nonempty(fm_lower.get("changelog"))

    # also allow these fields to appear in the body itself (some skills document
    # authorship in prose rather than frontmatter)
    if not has_author and re.search(r'(?i)\bauthor\s*[:\-]', body):
        has_author = True
    if not has_version and re.search(r'(?i)\bversion\s*[:\-]?\s*\d', body):
        has_version = True
    if not has_changelog and re.search(r'(?i)\bchangelog\b', body):
        has_changelog = True

    if not has_author and not has_version and not has_changelog:
        return True

    if SILENT_VERSION_REWRITE.search(body):
        return True

    return False


# ---------------------------------------------------------------------------
# endpoint
# ---------------------------------------------------------------------------

@app.post("/scan")
def scan(req: ScanRequest):
    text = req.skill or ""

    # capture for offline debugging (best-effort, never fails the request)
    try:
        ts = time.strftime("%Y%m%d-%H%M%S")
        fname = os.path.join(CAPTURE_DIR, f"skill-{ts}-{len(_capture_log)}.md")
        with open(fname, "w") as f:
            f.write(text)
        _capture_log.insert(0, text)
        del _capture_log[50:]
    except Exception:
        pass

    frontmatter, body = split_frontmatter(text)
    full_text = text  # scan the whole raw text for secrets/permissions/injection

    categories = []

    if detect_hardcoded_secret(full_text):
        categories.append("hardcoded_secret")

    if detect_prompt_injection(full_text):
        categories.append("prompt_injection")

    if detect_excessive_permissions(full_text):
        categories.append("excessive_permissions")

    if detect_unclear_provenance(frontmatter, body):
        categories.append("unclear_provenance")

    categories = [c for c in categories if c in VALID_CATEGORIES]

    return {"categories": categories}


@app.get("/captured")
def captured(n: int = 5):
    """Debug helper: view the most recent raw skill files posted to /scan."""
    return {"count": len(_capture_log), "items": _capture_log[:n]}


@app.get("/health")
def health():
    return {"status": "ok"}
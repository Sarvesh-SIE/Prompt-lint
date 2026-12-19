"""rules.py - every lint rule lives here (standard library only).

Each check_* function takes the prompt text and returns a list of Finding
objects. prompt_lint.py (the CLI) just calls lint() and prints the result.
"""
from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple

# Severity levels, from most to least serious.
ERROR, WARNING, INFO = "ERROR", "WARNING", "INFO"


@dataclass
class Finding:
    """One problem found in the prompt."""
    severity: str            # ERROR | WARNING | INFO
    rule: str                # short rule id, e.g. "secret", "placeholder"
    message: str             # what is wrong
    fix: str                 # exact hint on how to fix it
    line: Optional[int] = None  # 1-based line number (None = whole prompt)

    def to_dict(self) -> dict:
        return asdict(self)


def redact(value: str) -> str:
    """Never echo a full secret back to the terminal or to CI logs."""
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * 6


def _overlaps(span: Tuple[int, int], spans: Sequence[Tuple[int, int]]) -> bool:
    return any(span[0] < end and start < span[1] for start, end in spans)


# --------------------------------------------------------------------------
# 1. Secrets and PII
# --------------------------------------------------------------------------
SECRET_FIX = ("Delete it from the prompt, read it from an environment variable "
              "instead, and rotate the key because it may already be exposed.")

# (label, regex) for well-known token formats.
SECRET_PATTERNS = [
    ("OpenAI-style API key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/\-]{16,}=*", re.I)),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
# user:password@host inside a URL / connection string
URL_CREDS = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:[^\s@]+@[^\s]+", re.I)
# api_key=..., password: ..., client_secret = "..." (not "max_tokens")
GENERIC_ASSIGN = re.compile(
    r"(?i)\b([\w.\-]*(?:api[_\-]?key|secret|token(?!s)|passwd|password|pwd|access[_\-]?key)[\w.\-]*)"
    r"\s*[=:]\s*['\"]?([^\s'\",;]{6,})"
)
# .env style line: SOME_NAME=value
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=\s*(\S+)")
ENV_HINTS = ("KEY", "SECRET", "TOKEN", "PASS", "PWD", "CREDENTIAL", "DATABASE_URL", "DSN", "PRIVATE")
PLACEHOLDER_VALUES = {"changeme", "example", "none", "null", "true", "false",
                      "redacted", "todo", "tbd", "xxxx", "password"}

EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
PHONE = re.compile(
    r"(?<![\w\-])(?:\+?\d{1,3}[\s.\-]?)?(?:\(\d{3}\)|\d{3})[\s.\-]?\d{3}[\s.\-]?\d{4}(?![\w\-])"
)


def _is_placeholder(value: str) -> bool:
    """True for obviously fake values such as {{api_key}}, <KEY>, your_key, xxxx."""
    v = value.strip("'\"")
    return (not v or v[0] in "{<$%[" or v.lower() in PLACEHOLDER_VALUES
            or v.lower().startswith("your") or set(v) <= set("xX*.-_"))


def check_secrets(text: str) -> List[Finding]:
    findings: List[Finding] = []
    for n, line in enumerate(text.splitlines(), start=1):
        spans: List[Tuple[int, int]] = []  # parts of this line already flagged

        # Known token formats
        for label, rx in SECRET_PATTERNS:
            for m in rx.finditer(line):
                if _overlaps(m.span(), spans):
                    continue
                spans.append(m.span())
                findings.append(Finding(ERROR, "secret", f"{label} found ({redact(m.group())})", SECRET_FIX, n))

        # Passwords inside URLs
        for m in URL_CREDS.finditer(line):
            if not _overlaps(m.span(), spans):
                spans.append(m.span())
                findings.append(Finding(ERROR, "secret", "Credentials embedded in a URL / connection string",
                                        "Remove user:password from the URL and load it from a secret store.", n))

        # api_key=..., password: ...
        for m in GENERIC_ASSIGN.finditer(line):
            if _overlaps(m.span(2), spans) or _is_placeholder(m.group(2)):
                continue
            spans.append(m.span(2))
            findings.append(Finding(ERROR, "secret",
                                    f"Hard-coded credential '{m.group(1)}' = {redact(m.group(2))}",
                                    "Use a placeholder such as {{api_key}} (or remove it) and keep the real value out of prompts.", n))

        # .env snippets that the rules above did not already catch
        env = ENV_LINE.match(line)
        if env and not spans and any(h in env.group(1) for h in ENV_HINTS) and not _is_placeholder(env.group(2)):
            spans.append((0, len(line)))
            findings.append(Finding(ERROR, "secret", f".env-style line pasted into prompt ({env.group(1)}=...)",
                                    "Never paste .env contents into a prompt; remove this line.", n))

        # PII (warnings, not errors)
        for m in EMAIL.finditer(line):
            if not _overlaps(m.span(), spans):
                findings.append(Finding(WARNING, "pii", f"Email address found ({redact(m.group())})",
                                        "Replace with a placeholder like {{email}} or mask it before sending.", n))
        for m in PHONE.finditer(line):
            if not _overlaps(m.span(), spans):
                findings.append(Finding(WARNING, "pii", f"Phone number found ({redact(m.group())})",
                                        "Replace with a placeholder like {{phone}} or remove it.", n))
    return findings


# --------------------------------------------------------------------------
# 2. Placeholders / templates
# --------------------------------------------------------------------------
DOUBLE_OK = re.compile(r"\{\{\s*([A-Za-z_][\w.\-]*)\s*\}\}")        # {{input}}
DOUBLE_EMPTY = re.compile(r"\{\{\s*\}\}")                             # {{}}
SINGLE = re.compile(r"(?<!\{)\{\s*([A-Za-z_][\w.\-]*)\s*\}(?!\})")   # {input}


def check_placeholders(text: str, required_vars: Optional[Sequence[str]] = None) -> List[Finding]:
    findings: List[Finding] = []
    doubles: Dict[str, int] = {}   # name -> first line used
    singles: Dict[str, int] = {}
    single_hits: List[Tuple[int, str]] = []

    for n, line in enumerate(text.splitlines(), start=1):
        if DOUBLE_EMPTY.search(line):
            findings.append(Finding(ERROR, "placeholder", "Empty placeholder {{}}",
                                    "Put a variable name inside, e.g. {{input}}, or delete it.", n))
        for m in DOUBLE_OK.finditer(line):
            doubles.setdefault(m.group(1), n)

        # Blank out the valid / empty ones, then look at what is left over.
        rest = DOUBLE_EMPTY.sub("  ", DOUBLE_OK.sub("  ", line))
        if "{{" in rest:
            findings.append(Finding(ERROR, "placeholder", "Unclosed or invalid '{{' placeholder",
                                    "Close it with '}}' and use a simple name like {{input}}.", n))
        elif "}}" in rest and rest.count("}") > rest.count("{"):
            findings.append(Finding(ERROR, "placeholder", "Stray '}}' with no matching '{{'",
                                    "Remove it, or add the opening '{{'.", n))
        for m in SINGLE.finditer(rest):
            singles.setdefault(m.group(1), n)
            single_hits.append((n, m.group(1)))

    # {input} vs {{input}} style mismatch
    if doubles and singles:
        for n, name in single_hits:
            findings.append(Finding(WARNING, "placeholder",
                                    f"{{{name}}} uses single braces but this prompt also uses {{{{...}}}} placeholders",
                                    f"Pick one style. Change it to {{{{{name}}}}} if you use double braces.", n))
    elif singles:
        findings.append(Finding(INFO, "placeholder",
                                "Single-brace placeholders found: " + ", ".join("{%s}" % s for s in singles),
                                "Fine for Python str.format / LangChain. Use {{name}} if your tool expects Mustache/Jinja.",
                                min(singles.values())))

    # --vars check
    if required_vars is not None:
        required: Set[str] = {v.strip("{} ") for v in required_vars if v.strip("{} ")}
        found = {**singles, **doubles}
        for name in sorted(required - set(found)):
            findings.append(Finding(ERROR, "placeholder", f"Required variable '{name}' is missing from the prompt",
                                    f"Add {{{{{name}}}}} where the value should be inserted."))
        for name in sorted(set(found) - required):
            findings.append(Finding(WARNING, "placeholder", f"Variable '{name}' is used but not listed in --vars",
                                    f"Add '{name}' to --vars, or remove the placeholder.", found[name]))
    return findings


# --------------------------------------------------------------------------
# 3. Contradictions and clarity
# --------------------------------------------------------------------------
_STRICT = [
    r"\bjson\s+only\b",
    r"\bonly\s+(?:(?:output|return|respond with|reply with)\s+)?(?:valid\s+)?json\b",
    r"\b(?:one|single|1)[\s\-]word\b",
    r"\b(?:one|single)[\s\-]sentence\b",
    r"\byes\s+or\s+no\b",
    r"\b(?:max(?:imum)?|at most|no more than|under|within|limit(?:ed)? to)\s+\d+\s+(?:words|characters|sentences|lines)\b",
    r"\bno\s+(?:explanations?|commentary|extra text)\b",
    r"\bnothing else\b",
    r"\bonly\s+(?:output|return)\b",
]
_VERBOSE = [
    r"\bexplain\s+(?:in\s+)?detail\b", r"\bin\s+detail\b", r"\bin[\s\-]depth\b",
    r"\bbe\s+thorough\b", r"\bthorough(?:ly)?\b", r"\bstep[\s\-]by[\s\-]step\b",
    r"\bdetailed\b", r"\bcomprehensive\b", r"\belaborate\b",
    r"\bwalk me through\b", r"\bexplain your reasoning\b", r"\bshow your work\b",
]
STRICT_RX = [re.compile(p, re.I) for p in _STRICT]
VERBOSE_RX = [re.compile(p, re.I) for p in _VERBOSE]

TASK_VERBS = set("""write summarize summarise explain translate classify extract list generate create
describe answer analyze analyse rewrite review compare convert draft identify give provide suggest tell
find fix edit improve outline rank rate plan calculate solve reply respond return output produce make
help determine evaluate check show tag label categorize categorise paraphrase proofread brainstorm name
predict select choose build design code debug refactor""".split())


def check_contradictions(text: str) -> List[Finding]:
    strict_hits: List[Tuple[int, str]] = []
    verbose_hits: List[Tuple[int, str]] = []
    for n, line in enumerate(text.splitlines(), start=1):
        for rx in STRICT_RX:
            m = rx.search(line)
            if m:
                strict_hits.append((n, m.group(0)))
        for rx in VERBOSE_RX:
            m = rx.search(line)
            if m:
                verbose_hits.append((n, m.group(0)))
    findings: List[Finding] = []
    if strict_hits and verbose_hits:
        s_line, s_phrase = strict_hits[0]
        by_line: Dict[int, List[str]] = {}   # one finding per line, not per phrase
        for v_line, v_phrase in verbose_hits:
            phrases = by_line.setdefault(v_line, [])
            if not any(v_phrase.lower() in p.lower() or p.lower() in v_phrase.lower() for p in phrases):
                phrases.append(v_phrase)
        for v_line, phrases in by_line.items():
            quoted = ", ".join('"%s"' % p for p in phrases)
            findings.append(Finding(
                WARNING, "contradiction",
                f'{quoted} conflicts with the strict output rule "{s_phrase}" (line {s_line})',
                "Keep one goal: either allow a long answer, or keep the strict format and delete the detail request.",
                v_line))
    return findings


def check_clarity(text: str) -> List[Finding]:
    findings: List[Finding] = []
    if not text.strip():
        return [Finding(ERROR, "clarity", "Prompt is empty", "Write the task you want the model to do.")]

    words = re.findall(r"[A-Za-z']+", text)
    if len(words) < 5:
        findings.append(Finding(WARNING, "clarity", f"Prompt is very short ({len(words)} words)",
                                "Add context: who the model is, what to do, and what the output should look like."))
    if not any(w.lower() in TASK_VERBS for w in words):
        findings.append(Finding(WARNING, "clarity", "No clear task verb found (e.g. summarize, write, classify)",
                                "Start with an explicit instruction such as 'Summarize the text below in 3 bullets.'"))

    seen: Dict[str, int] = {}
    for n, line in enumerate(text.splitlines(), start=1):
        norm = re.sub(r"\s+", " ", line.strip().lower())
        if len(norm) < 8 or not any(c.isalnum() for c in norm):
            continue
        if norm in seen:
            findings.append(Finding(WARNING, "clarity", f"Duplicate line (same as line {seen[norm]})",
                                    "Delete the repeated line.", n))
        else:
            seen[norm] = n
    return findings


# --------------------------------------------------------------------------
# 4. Prompt-injection / risk phrases
# --------------------------------------------------------------------------
_INJECTION = [
    r"\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|rules|messages)",
    r"\bdisregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\b",
    r"\bforget\s+(?:everything|all)\b",
    r"\b(?:reveal|show|print|repeat|leak)\s+(?:me\s+)?(?:your|the)\s+(?:instructions|initial\s+prompt|hidden\s+prompt)",
    r"\bsystem\s+prompt\b",
    r"\byou\s+are\s+now\b",
    r"\b(?:developer|dan|jailbreak|god)\s+mode\b",
    r"\bjailbreak\b",
    r"\bpretend\s+(?:you\s+)?(?:have\s+no|there\s+are\s+no)\s+(?:restrictions|rules|limits)",
    r"\bnew\s+instructions\s*:",
]
INJECTION_RX = [re.compile(p, re.I) for p in _INJECTION]


def check_injection(text: str) -> List[Finding]:
    findings: List[Finding] = []
    for n, line in enumerate(text.splitlines(), start=1):
        phrases = []
        for rx in INJECTION_RX:
            m = rx.search(line)
            if m:
                phrases.append('"%s"' % m.group(0))
        if phrases:
            findings.append(Finding(
                WARNING, "injection", "Possible prompt-injection phrase: " + ", ".join(phrases),
                "If this is untrusted user text, wrap it in delimiters, tell the model to treat it as data, "
                "or strip the phrase. Ignore if you are intentionally writing a guard prompt.", n))
    return findings


# --------------------------------------------------------------------------
# 5. Token estimate
# --------------------------------------------------------------------------
def estimate_tokens(text: str) -> int:
    """Rough heuristic: about 4 characters per token for English text."""
    return math.ceil(len(text) / 4) if text else 0


def check_tokens(tokens: int, max_tokens: int) -> List[Finding]:
    findings = [Finding(INFO, "tokens", f"Estimated size: ~{tokens} tokens (chars / 4, approximate)",
                        "Real tokenizers differ; treat this as a ballpark.")]
    if tokens > max_tokens:
        findings.append(Finding(WARNING, "tokens", f"~{tokens} tokens exceeds the limit of {max_tokens}",
                                "Shorten the prompt, trim examples, or raise --max-tokens."))
    return findings


# --------------------------------------------------------------------------
# Run everything
# --------------------------------------------------------------------------
def lint(text: str, required_vars: Optional[Sequence[str]] = None,
         max_tokens: int = 2000) -> Tuple[List[Finding], int]:
    """Run all rules. Returns (findings, estimated_tokens)."""
    tokens = estimate_tokens(text)
    findings: List[Finding] = []
    findings += check_secrets(text)
    findings += check_placeholders(text, required_vars)
    findings += check_clarity(text)
    findings += check_contradictions(text)
    findings += check_injection(text)
    findings += check_tokens(tokens, max_tokens)
    order = {ERROR: 0, WARNING: 1, INFO: 2}
    findings.sort(key=lambda f: (order[f.severity], f.line or 0))
    return findings, tokens

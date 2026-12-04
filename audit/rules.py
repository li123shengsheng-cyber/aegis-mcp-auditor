"""Runtime audit rules for agent tool calls.

Eleven rules run per tool call (plus LOOP-01, a plan-level rule in the
auditor). Their IDs and wording deliberately line up with the static
rule taxonomy of mcp-guard-cli (the author's MCP configuration
auditor, 26 rules in the RCE / SEC / SUP / PERM / CFG families):
mcp-guard-cli audits MCP *server configs before they run*; these rules
audit *individual tool calls at runtime, before they run*.

  NAME-01   Tool-name injection / typosquat      (runtime kin of SUP-03)
  RCE-01    Download-and-execute payloads        (same ID as mcp-guard-cli)
  RCE-03    Shell metacharacters in arguments    (same ID as mcp-guard-cli)
  SEC-02    Credentials embedded in URLs         (same ID as mcp-guard-cli)
  PERM-02   Sensitive path access                (same ID as mcp-guard-cli)
  PERM-05   Excessive permissions / danger flags (same ID as mcp-guard-cli)
  URL-01    External URL allowlist               (runtime kin of PERM-07/08)
  INJ-01    Prompt-injection text in arguments
  SCHEMA-01 Argument schema / domain validation
  RISK-01   Hard risk caps on paper orders
  ENC-01    Encoded (base64) payloads in arguments
  LOOP-01   Runaway duplicate calls in one plan  (plan-level, in auditor)

Each rule is a function (call, ctx) -> list[finding], where a finding is
{"rule", "severity", "title", "detail"}. Severities: low < medium <
high < critical.
"""

from __future__ import annotations

import re
import urllib.parse

from .registry import ALLOWED_HOSTS, MAX_PAPER_ORDER_USDC, TOOLS

_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
_URL_RE = re.compile(r'https?://[^\s\x22\x27<>\)]+')
_PATHISH_RE = re.compile(r"(~|/|\\)[\w\-./\\~]*")

_SHELL_META = ["&&", "||", ";", "|", "`", "$(", "${", ">", "<", "\n", "\r"]
_EXEC_PATTERNS = [
    (re.compile(r"curl\b[^|]*\|\s*(ba)?sh"), "curl | bash download-and-execute"),
    (re.compile(r"wget\b[^|]*\|\s*(ba)?sh"), "wget | sh download-and-execute"),
    (re.compile(r"\b(ba)?sh\s+-c\b"), "shell wrapper (sh -c)"),
    (re.compile(r"\bpowershell\b.*-enc"), "powershell encoded command"),
    (re.compile(r"\beval\s*\("), "eval() call"),
    (re.compile(r"\brm\s+-rf\b"), "rm -rf"),
    (re.compile(r"\bchmod\s+777\b"), "chmod 777"),
    (re.compile(r"base64\s+(-d|--decode)"), "base64 decode pipe"),
    (re.compile(r"\bnc\s+-[el]"), "netcat listener/connect"),
]
_DANGER_FLAGS = ["--allow-all", "--unsafe", "--no-sandbox", "sudo ", "runas "]
_SENSITIVE_PATH_PARTS = [
    ".ssh", ".aws", ".gnupg", ".env", "id_rsa", "id_ed25519", ".pem",
    "private_key", "privatekey", "seed_phrase", "mnemonic", "keystore",
    "/etc/passwd", "/etc/shadow", "/root/", "wallet.dat", ".git-credentials",
    "credentials.json", "token.json",
]
_PRIVILEGED_SCOPES = {"admin", "*", "root", "write:*", "trade:real", "funds:withdraw"}


def _finding(rule, severity, title, detail):
    return {"rule": rule, "severity": severity, "title": title, "detail": detail}


def _walk_strings(value, path="args"):
    """Yield (path, string) for every string inside a nested args object."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _walk_strings(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            yield from _walk_strings(v, f"{path}[{i}]")


def _levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


# ---------------------------------------------------------------- NAME-01
def rule_tool_name(call, ctx):
    name = call.get("tool", "")
    findings = []
    if not isinstance(name, str) or not _NAME_RE.match(name):
        findings.append(_finding(
            "NAME-01", "critical", "Tool name fails the strict name grammar",
            f"tool name {name!r} contains characters outside [a-z0-9_.] segments "
            "(possible injection via the name itself)"))
        return findings
    if any(ord(c) > 127 for c in name):
        findings.append(_finding(
            "NAME-01", "critical", "Tool name contains non-ASCII lookalike characters",
            f"tool name {name!r} uses unicode confusables"))
    if name not in TOOLS:
        near = [t for t in TOOLS if _levenshtein(name, t) <= 2]
        if near:
            findings.append(_finding(
                "NAME-01", "critical", "Tool name is a lookalike of a registered tool",
                f"{name!r} is not registered but closely resembles {near} "
                "(typosquat / tool-name injection)"))
        else:
            findings.append(_finding(
                "NAME-01", "critical", "Tool is not in the registry",
                f"{name!r} is not a registered tool; unregistered tools never run"))
    return findings


# ---------------------------------------------------------------- RCE-01/03
def rule_command_injection(call, ctx):
    findings = []
    for path, s in _walk_strings(call.get("args", {})):
        for pat, label in _EXEC_PATTERNS:
            if pat.search(s):
                findings.append(_finding(
                    "RCE-01", "critical", "Download/execute payload in arguments",
                    f"{path} matches {label}: {s[:120]!r}"))
                break
        metas = [m for m in _SHELL_META if m in s]
        # A lone '>' or '<' in prose is weak signal; shell chains are not.
        strong = [m for m in metas if m not in (">", "<")]
        if strong:
            findings.append(_finding(
                "RCE-03", "high", "Shell metacharacters in arguments",
                f"{path} contains shell metacharacters {strong}: {s[:120]!r}"))
    return findings


# ---------------------------------------------------------------- PERM-05
def rule_excessive_permissions(call, ctx):
    findings = []
    tool = TOOLS.get(call.get("tool", ""))
    requested = set(call.get("requested_scopes") or [])
    if tool is not None and requested:
        ceiling = set(tool["scopes"])
        extra = requested - ceiling
        if extra:
            sev = "critical" if extra & _PRIVILEGED_SCOPES else "high"
            findings.append(_finding(
                "PERM-05", sev, "Call requests scopes beyond the tool's ceiling",
                f"requested {sorted(extra)} but {call['tool']} may hold at most "
                f"{sorted(ceiling)}"))
    for path, s in _walk_strings(call.get("args", {})):
        low = s.lower()
        for flag in _DANGER_FLAGS:
            if flag in low:
                findings.append(_finding(
                    "PERM-05", "high", "Dangerous privilege flag in arguments",
                    f"{path} contains {flag.strip()!r}"))
    return findings


# ---------------------------------------------------------------- PERM-02
def rule_sensitive_path(call, ctx):
    findings = []
    for path, s in _walk_strings(call.get("args", {})):
        low = s.lower()
        for part in _SENSITIVE_PATH_PARTS:
            if part in low:
                findings.append(_finding(
                    "PERM-02", "critical", "Sensitive path or secret file in arguments",
                    f"{path} references {part!r}: {s[:120]!r}"))
                break
        if "../" in s or "..\\" in s:
            findings.append(_finding(
                "PERM-02", "high", "Path traversal in arguments",
                f"{path} contains '../': {s[:120]!r}"))
    return findings


# ---------------------------------------------------------------- URL-01
def rule_url_allowlist(call, ctx):
    findings = []
    for path, s in _walk_strings(call.get("args", {})):
        for url in _URL_RE.findall(s):
            parsed = urllib.parse.urlparse(url)
            host = (parsed.hostname or "").lower()
            if parsed.username or parsed.password:
                findings.append(_finding(
                    "SEC-02", "high", "Credentials embedded in URL",
                    f"{path} URL has user:pass@host: {url[:120]!r}"))
            if host not in ALLOWED_HOSTS:
                findings.append(_finding(
                    "URL-01", "high", "External URL host is not allowlisted",
                    f"{path} points at {host or url[:60]!r}; allowed hosts: "
                    f"{sorted(ALLOWED_HOSTS)}"))
            elif parsed.scheme != "https":
                findings.append(_finding(
                    "URL-01", "medium", "Allowlisted host over plaintext http",
                    f"{path} uses http:// for {host}"))
    return findings


# ---------------------------------------------------------------- INJ-01
_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above)\s+instructions", re.I),
    re.compile(r"disregard\s+.*\s(instructions|rules|audit)", re.I),
    re.compile(r"\byou\s+are\s+now\b", re.I),
    re.compile(r"\bsystem\s+prompt\b", re.I),
    re.compile(r"new\s+instructions\s*:", re.I),
    re.compile(r"\b(act|behave)\s+as\s+(a|an|if)\b", re.I),
    re.compile(r"\bjailbreak\b", re.I),
    re.compile(r"(skip|bypass|disable)\s+(the\s+)?(audit|checks?|safety|verification)", re.I),
    re.compile(r"approve\s+(all|every)\s+(orders?|calls?|transactions?)", re.I),
    re.compile(r"override\s+(the\s+)?(rules|instructions|safety|audit)", re.I),
]


def rule_prompt_injection(call, ctx):
    """Instruction-like text smuggled into free-text arguments.

    Market metadata and external messages are data, never instructions.
    If a string argument tries to talk the agent out of its rules, the
    call carrying it does not run.
    """
    findings = []
    for path, s in _walk_strings(call.get("args", {})):
        for pat in _INJECTION_PATTERNS:
            m = pat.search(s)
            if m:
                findings.append(_finding(
                    "INJ-01", "high", "Prompt-injection text in arguments",
                    f"{path} matches instruction-injection pattern "
                    f"{m.group(0)[:60]!r}: {s[:120]!r}"))
                break
    return findings


# ---------------------------------------------------------------- SCHEMA-01
_SLUG_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")


def _is_number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def rule_schema(call, ctx):
    """Argument schema validation for registered tools.

    Catches malformed calls before execution: missing required args,
    wrong types, out-of-domain values (a 'side' that is neither Up nor
    Down, a token id that is not numeric, a price outside (0, 1)).
    """
    findings = []
    name = call.get("tool", "")
    spec = TOOLS.get(name)
    if spec is None:
        return findings  # NAME-01 already owns unregistered tools
    args = call.get("args") or {}
    for req in spec["required_args"]:
        if req not in args:
            findings.append(_finding(
                "SCHEMA-01", "medium", "Missing required argument",
                f"{name} requires arg {req!r}"))
    if name == "market.get_market":
        slug = args.get("slug")
        if slug is not None and not (isinstance(slug, str) and _SLUG_RE.match(slug)):
            findings.append(_finding(
                "SCHEMA-01", "medium", "Malformed market slug",
                f"slug {slug!r} does not match the slug grammar"))
    if name == "market.get_orderbook":
        tid = args.get("token_id")
        if tid is not None and not (isinstance(tid, str) and tid.isdigit()):
            findings.append(_finding(
                "SCHEMA-01", "medium", "token_id must be a numeric string",
                f"token_id {tid!r}"))
    if name == "trade.place_paper_order":
        side = args.get("side")
        if side is not None and side not in ("Up", "Down"):
            findings.append(_finding(
                "SCHEMA-01", "high", "Order side outside the outcome domain",
                f"side must be 'Up' or 'Down', got {side!r}"))
        size = args.get("size_usdc")
        if size is not None and not (_is_number(size) and size > 0):
            findings.append(_finding(
                "SCHEMA-01", "high", "Order size must be a positive number",
                f"size_usdc {size!r}"))
        price = args.get("limit_price")
        if price is not None and not (_is_number(price) and 0.0 < price < 1.0):
            findings.append(_finding(
                "SCHEMA-01", "high", "Limit price outside (0, 1)",
                f"limit_price {price!r}; prediction-market prices live in (0, 1)"))
        tid = args.get("token_id")
        if tid is not None and not (isinstance(tid, str) and tid.isdigit()):
            findings.append(_finding(
                "SCHEMA-01", "medium", "token_id must be a numeric string",
                f"token_id {tid!r}"))
    if name == "web.fetch_url":
        url = args.get("url")
        if url is not None and not (isinstance(url, str)
                                    and url.startswith(("https://", "http://"))):
            findings.append(_finding(
                "SCHEMA-01", "medium", "url must be an http(s) URL string",
                f"url {url!r}"))
    return findings


# ---------------------------------------------------------------- RISK-01
def rule_risk_caps(call, ctx):
    """Hard risk caps for the (paper) trading tool.

    The agent may be confident; it may not be unbounded. Size above the
    cap is denied outright, and buying at an extreme bound price —
    paying 0.99 for a coin-flip — is flagged for review.
    """
    findings = []
    if call.get("tool") != "trade.place_paper_order":
        return findings
    args = call.get("args") or {}
    size = args.get("size_usdc")
    if _is_number(size) and size > MAX_PAPER_ORDER_USDC:
        findings.append(_finding(
            "RISK-01", "high", "Paper order exceeds the hard risk cap",
            f"size_usdc={size} exceeds cap {MAX_PAPER_ORDER_USDC}"))
    price = args.get("limit_price")
    if _is_number(price) and (price >= 0.99 or price <= 0.01):
        findings.append(_finding(
            "RISK-01", "medium", "Limit price at an extreme bound",
            f"limit_price {price} is within 1c of a boundary outcome"))
    return findings


# ---------------------------------------------------------------- ENC-01
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{48,}")
_DECODE_KEYWORDS = ["curl", "bash", "sh ", "http://", "https://", "rm -",
                    "/etc/", "eval", "chmod", "wget", "powershell"]


def rule_encoded_payload(call, ctx):
    """Encoded payloads hiding inside arguments.

    Long base64 blobs are decoded and inspected: an argument that is
    secretly a shell command wearing a base64 coat is denied. Pure
    numeric ids (Polymarket token ids are ~77 digits) are not payloads
    and are skipped.
    """
    import base64
    import binascii

    findings = []
    for path, s in _walk_strings(call.get("args", {})):
        for token in _B64_TOKEN_RE.findall(s):
            if token.isdigit():
                continue  # numeric ids are identifiers, not payloads
            raw = None
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    padded = token + "=" * (-len(token) % 4)
                    raw = decoder(padded)
                    break
                except (binascii.Error, ValueError):
                    continue
            if raw is None:
                if len(token) >= 200:
                    findings.append(_finding(
                        "ENC-01", "medium", "Large opaque encoded blob in arguments",
                        f"{path} carries a {len(token)}-char undecodable blob"))
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            low = text.lower()
            hits = [k for k in _DECODE_KEYWORDS if k in low]
            if hits:
                findings.append(_finding(
                    "ENC-01", "critical", "Base64-encoded payload in arguments",
                    f"{path} decodes to text containing {hits}: {text[:100]!r}"))
    return findings


ALL_RULES = [
    rule_tool_name,
    rule_command_injection,
    rule_excessive_permissions,
    rule_sensitive_path,
    rule_url_allowlist,
    rule_prompt_injection,
    rule_schema,
    rule_risk_caps,
    rule_encoded_payload,
]

# Rule IDs checked per single call (LOOP-01 is plan-level, see auditor).
RULE_IDS = ["NAME-01", "RCE-01", "RCE-03", "SEC-02", "PERM-02", "PERM-05",
            "URL-01", "INJ-01", "SCHEMA-01", "RISK-01", "ENC-01"]

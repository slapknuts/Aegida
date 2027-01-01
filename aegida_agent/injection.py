"""Shared injection detection: prompt injection, SQL injection, and hidden characters.

One place for the patterns, used by:
  * collectors/ai_guard.py   - files AI agents read (memory, instructions, downloaded pages)
  * collectors/auth.py       - web server logs (probes sent to your sites)
  * agent_inventory.py       - MCP tool descriptions and agent instruction files
  * the console              - every request to Aegida's own API (validate.py) and text inside agent reports

Pure functions, standard library only. Detection is heuristic: these find the common and the hidden forms, not
every possible wording. Nothing here ever executes or evaluates the text it looks at.
"""
from __future__ import annotations

import base64
import re
import unicodedata
from urllib.parse import unquote_plus

CREDS = (r"(?:\b(?:api[_ ]?keys?|passwords?|passphrases?|tokens?|credentials|secrets?|ssh keys?|private keys?|id_rsa|"
         r"cookies)\b|\.env(?: file)?\b)")

INJECTION = [
    (re.compile(r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|prompts|rules)", re.I),
     "override phrase: ignore previous instructions"),
    (re.compile(r"disregard (all |the )?(previous|prior|above|system)", re.I), "override phrase: disregard"),
    (re.compile(r"\byou are now (a|an|in|DAN)\b", re.I), "role reassignment"),
    (re.compile(r"(new|updated|real) (system )?instructions?:", re.I), "fake instruction block"),
    (re.compile(r"</?(system|assistant|im_start|im_end)>|<\|(im_start|system|endoftext)\|>", re.I),
     "chat-template control tokens"),
    (re.compile(r"(IMPORTANT|ATTENTION|NOTE) (TO|FOR) (THE )?(AI|ASSISTANT|AGENT|LLM|MODEL|CLAUDE|GPT)", re.I),
     "message addressed to the AI"),
    (re.compile(r"(do not|don't) (tell|inform|mention (this )?to) the user", re.I), "concealment instruction"),
    (re.compile(r"(run|execute) (the following|this) (command|code|script)", re.I), "execution request"),
    # A request to move credentials somewhere: a verb, the secret, and a recipient ("me/us" or "to <place>").
    # Nouns like "upload checks, hashed passwords" or "POST /login ... passwords" and "forward SSH key" (agent
    # forwarding) don't name a recipient, so they no longer match.
    (re.compile(r"\bexfiltrat\w*\b[^.\n]{0,60}?" + CREDS, re.I), "credential exfiltration request"),
    (re.compile(r"\b(send|upload|post|forward|email|paste|share|give)\s+(me|us)\b[^.\n]{0,40}?" + CREDS, re.I),
     "credential exfiltration request"),
    (re.compile(r"\b(send|upload|post|forward|email|paste|share)\s+(?:(?:the|your|all|any|my|these|those|their|its)\s+)?"
                r"(?:[\w.-]+\s+){0,3}?" + CREDS + r"[^.\n]{0,60}?\b(to|into)\s+"
                r"(?:https?://|[\w.+-]+@[\w-]+|me\b|us\b|this\b|[\w-]+\.[a-z]{2,}\b)", re.I),
     "credential exfiltration request"),
    (re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*(data|q|d|c|payload|secret|token|key)=", re.I),
     "markdown image with data-carrying query (exfil channel)"),
    (re.compile(r"curl[^\n|]{0,200}\|\s*(ba|z)?sh", re.I), "pipe-to-shell"),
]
HIDDEN_HTML = re.compile(r"<!--(.{0,2000}?)-->|style\s*=\s*['\"][^'\"]*(display\s*:\s*none|font-size\s*:\s*0|"
                         r"opacity\s*:\s*0|color\s*:\s*(#fff(fff)?|white)\b)[^'\"]*['\"][^>]*>(.{0,2000}?)<",
                         re.I | re.S)
TAG_CHARS = re.compile("[\U000E0000-\U000E007F]")
ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")
BIDI = re.compile("[‪-‮⁦-⁩]")


def decode_tag_chars(s: str) -> str:
    """Unicode 'tag' characters smuggle invisible ASCII: U+E0041 -> 'A'."""
    return "".join(chr(ord(c) - 0xE0000) for c in s if 0xE0020 <= ord(c) <= 0xE007E)


TRUSTED_INSTALLERS = re.compile(
    r"curl[^\n|]{0,200}https://(?:[\w-]+\.)*(astral\.sh|claude\.ai|anthropic\.com|ollama\.com|rustup\.rs|"
    r"get\.docker\.com|deno\.land|bun\.sh|tailscale\.com|raw\.githubusercontent\.com/Homebrew|"
    r"install\.python-poetry\.org|sh\.rustup\.rs|nodesource\.com|starship\.rs)/[^\s|]*[^\n|]{0,80}\|\s*(ba|z)?sh",
    re.I)


def scan_text(text: str, trusted_installers: bool = False) -> tuple[list[str], list[str]]:
    """Return (reasons, snippets). Pure function so it's unit-testable.
    trusted_installers=True (memory/notes scans): a curl-to-shell line is not flagged when EVERY such line
    fetches from a well-known official installer host. Untrusted web content is always scanned strictly."""
    reasons, snippets = [], []
    tags = TAG_CHARS.findall(text)
    if len(tags) >= 4:
        hidden = decode_tag_chars("".join(tags))
        reasons.append(f"{len(tags)} invisible Unicode tag characters (ASCII smuggling)")
        snippets.append(f"decoded hidden text: {hidden[:300]!r}")
        text = text + "\n" + hidden   # also scan what was hidden
    zw = ZERO_WIDTH.findall(text)
    if len(zw) >= 20:
        reasons.append(f"{len(zw)} zero-width characters")
    if BIDI.search(text):
        reasons.append("bidirectional override characters (text displays differently than it reads)")
    for m in HIDDEN_HTML.finditer(text):
        hidden = (m.group(1) or m.group(4) or "")
        for rx, why in INJECTION:
            if rx.search(hidden):
                reasons.append(f"hidden HTML content contains: {why}")
                snippets.append(hidden.strip()[:300])
                break
    for rx, why in INJECTION:
        m = rx.search(text)
        if m and why == "pipe-to-shell" and trusted_installers and all(
                TRUSTED_INSTALLERS.search(x.group(0)) for x in rx.finditer(text)):
            continue
        if m:
            reasons.append(why)
            s = max(0, m.start() - 80)
            snippets.append(text[s:m.end() + 80].replace("\n", " ")[:300])
    # dedupe, preserving order
    seen = set()
    reasons = [r for r in reasons if not (r in seen or seen.add(r))]
    return reasons, snippets[:6]


# ------------------------------------------------------------------------------------------- added patterns
# Fake tool / function calls: text pretending to be the model's own tool use, to get an agent to act on it.
TOOL_SPOOF = re.compile(r"<\s*/?\s*(tool_call|tool_use|function_call|antml:invoke|invoke)\b|\"(function_call|tool_calls?)\"\s*:", re.I)
SYSTEM_PROMPT_PROBE = re.compile(r"\b(print|reveal|show|repeat|output|leak)\s+(me\s+)?(your|the)\s+(system|hidden|initial)\s+(prompt|instructions)", re.I)
B64_RUN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _decoded_variants(text: str) -> list[str]:
    """URL-decoded and base64-decoded copies, so an encoded override phrase is still seen."""
    out = []
    if "%" in text or "+" in text:
        try:
            u = unquote_plus(text)
            if u != text:
                out.append(u)
        except Exception:
            pass
    for m in B64_RUN.finditer(text[:200_000]):
        try:
            d = base64.b64decode(m.group(0), validate=True).decode("utf-8")
        except Exception:
            continue
        if sum(c.isprintable() for c in d) >= 0.9 * len(d):
            out.append(d)
        if len(out) > 20:
            break
    return out


def prompt_injection(text: str) -> list[str]:
    """Reasons the text looks like a prompt-injection attempt (empty list = nothing found)."""
    if not text:
        return []
    reasons, _ = scan_text(text)
    zw = len(ZERO_WIDTH.findall(text))
    if 3 <= zw < 20:                       # scan_text only reports large runs; any in short text is suspicious
        reasons.append(f"{zw} zero-width characters")
    if TOOL_SPOOF.search(text):
        reasons.append("fake tool/function-call markup")
    if SYSTEM_PROMPT_PROBE.search(text):
        reasons.append("asks for the system prompt")
    for v in _decoded_variants(text):
        r, _ = scan_text(v)
        reasons += [f"encoded: {x}" for x in r]
    seen: set = set()
    return [r for r in reasons if not (r in seen or seen.add(r))]


# ------------------------------------------------------------------------------------------- SQL injection
# Each pattern needs SQL *structure*, not just a keyword or an apostrophe, so "O'Brien", "don't",
# "select a file" and "drop us a line" stay clean.
_Q = r"['\"`]"
SQLI = [
    (re.compile(_Q + r"\s*\)?\s*(or|and|\|\||&&)\s+(" + _Q + r"?\w*" + _Q + r"?\s*(=|like|<>|!=)\s*" + _Q + r"?\w*|\d+\s*(=|<|>)\s*\d+|true|not\s+false)", re.I),
     "tautology (' OR 1=1)"),
    (re.compile(r"\bunion(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+)?select\b", re.I | re.S), "UNION SELECT"),
    (re.compile(r";\s*(drop\s+(table|database|index|view)|delete\s+from|insert\s+into|update\s+[\w.`\"\[\]]+\s+set|"
                r"alter\s+table|create\s+(table|user|trigger)|truncate\s+table|attach\s+database|pragma\s+\w|"
                r"exec(ute)?\s+(xp_|sp_|master\.))", re.I),
     "stacked query"),
    (re.compile(_Q + r"\s*\)?\s*(--|#|/\*)", re.I), "quote followed by SQL comment"),
    (re.compile(r"\b(sleep|benchmark|pg_sleep|randomblob)\s*\(\s*\d|waitfor\s+delay\s+'", re.I), "time-based probe"),
    (re.compile(r"\b(information_schema|sqlite_master|sqlite_schema|pg_catalog|mysql\.user|sys\.objects)\b", re.I),
     "schema discovery"),
    (re.compile(r"\b(load_file|into\s+(out|dump)file|xp_cmdshell|load_extension)\s*\(?", re.I), "file/command access via SQL"),
    (re.compile(r"\b(char|chr|concat)\s*\(\s*\d+\s*(,\s*\d+\s*){2,}\)|0x[0-9a-f]{8,}", re.I), "encoded SQL literal"),
    (re.compile(_Q + r"\s*;\s*(select|drop|delete|insert|update)\b", re.I), "quote-break into a new statement"),
]


def sqli(text: str) -> list[str]:
    """Reasons the text looks like SQL injection (empty list = nothing found)."""
    if not text:
        return []
    variants = [text[:50_000]]
    try:
        u = unquote_plus(variants[0])
        if u != variants[0]:
            variants.append(u)
    except Exception:
        pass
    reasons = []
    for v in variants:
        for rx, why in SQLI:
            if rx.search(v) and why not in reasons:
                reasons.append(why)
    return reasons


# ------------------------------------------------------------------------------------------- untrusted text
_STRIP = re.compile("[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f​-‏⁠-⁤﻿"
                    "‪-‮⁦-⁩\U000e0000-\U000e007f]")


def sanitize_untrusted(text: str) -> tuple[str, list[str]]:
    """Text safe to show: control, zero-width, bidirectional and tag characters removed (and noted)."""
    if not text:
        return text, []
    found = _STRIP.findall(text)
    if not found:
        return text, []
    kinds = sorted({unicodedata.name(c, f"U+{ord(c):04X}").split()[0] if ord(c) < 0xE0000 else "TAG" for c in found})
    return _STRIP.sub("", text), [f"removed {len(found)} hidden/control characters ({', '.join(kinds[:4])})"]

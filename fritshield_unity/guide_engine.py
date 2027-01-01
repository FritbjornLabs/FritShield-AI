"""
Live Structured User's Guide & Contextual Coach Engine for FritShield Unity HUD.

Parses `docs/UNITY_HUD_USERS_GUIDE.md` dynamically (from repo, `/opt/sentinel-healer/docs/`,
or `/usr/share/doc/fritshield-unity*/`) into searchable, role-aware sections, symbol/acronym
lookup tables, contextual workspace recommendations, and CSP-safe GenUI v2 `composed`
training panels that users (or the AI) can manifest directly into the active HUD grid.

Security invariants:
- 100% read-only document parsing (never executes shell commands or raw HTML/JS).
- Strictly obeys Host vs. Node role isolation (Host-only try-it actions never appear on Nodes).
- Strictly obeys the Pull-Only End-User Security Boundary.
"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .genui_engine import validate_genui_blueprint

REPO_ROOT = Path(__file__).resolve().parent.parent

SECTION_META: Dict[int, Dict[str, Any]] = {
    1: {
        "id": "mental_model",
        "short_title": "Mental Model & Editions",
        "tone": "emerald",
        "keywords": [
            "mental model", "what is", "overview", "basics", "getting started", "new user",
            "beginner", "start", "sandbox", "live mode", "host edition", "node edition",
            "edition", "role", "architecture", "invariant", "pull-only", "hub and spoke",
        ],
        "try_actions": [
            {"type": "cli", "label": "Inspect Role (whoami)", "tone": "cyan", "command": "whoami", "role": "shared"},
            {"type": "cli", "label": "Run Doctor Check", "tone": "emerald", "command": "doctor", "role": "shared"},
            {"type": "guide", "label": "Next: Visual Tour", "tone": "primary", "section": "visual_tour", "mode": "drawer", "role": "shared"},
        ],
    },
    2: {
        "id": "launch_auth",
        "short_title": "Launching & Session Auth",
        "tone": "cyan",
        "keywords": [
            "launch", "open", "start hud", "auth", "authentication", "401", "cookie",
            "httponly", "ticket", "session", "fritshield-unity-ui", "8797", "8787",
            "redirect", "systemd", "service", "login", "browser",
        ],
        "try_actions": [
            {"type": "cli", "label": "Check Active Runtime (env)", "tone": "cyan", "command": "env", "role": "shared"},
            {"type": "cli", "label": "Check Services", "tone": "emerald", "command": "service status", "role": "shared"},
            {"type": "guide", "label": "Troubleshooting FAQ", "tone": "gold", "section": "guardrails_faq", "mode": "drawer", "role": "shared"},
        ],
    },
    3: {
        "id": "visual_tour",
        "short_title": "HUD Visual Tour & Presets",
        "tone": "primary",
        "keywords": [
            "tour", "visual", "bar", "topbar", "vitals", "banner", "stage", "transcript",
            "chat", "comms", "fleet chat", "mention", "@host", "@all", "pipeline",
            "skillset", "catalog", "preset", "presets", "command center", "layout", "bridge",
        ],
        "try_actions": [
            {"type": "preset", "label": "Command Center Preset", "tone": "primary", "preset": "command_center", "role": "host"},
            {"type": "preset", "label": "Minimal Tier-0 Preset", "tone": "primary", "preset": "minimal_tier0", "role": "node"},
            {"type": "cli", "label": "Live Vitals Snapshot", "tone": "cyan", "command": "vitals", "role": "shared"},
            {"type": "guide", "label": "Next: Adaptive GenUI v2", "tone": "emerald", "section": "genui", "mode": "drawer", "role": "shared"},
        ],
    },
    4: {
        "id": "genui",
        "short_title": "Adaptive GenUI v2",
        "tone": "cyan",
        "keywords": [
            "genui", "generative", "adaptive", "reshape", "customize", "blueprint", "json",
            "primitive", "primitives", "widget", "widgets", "refine", "generate", "undo",
            "redo", "save view", "saved views", "resize", "columns", "war room", "cockpit",
            "sparkline", "chart", "stepper", "tabs", "recipe", "recipes", "dashboard",
        ],
        "try_actions": [
            {"type": "genui", "label": "Try: Live System Monitor", "tone": "cyan", "prompt": "build a live system monitor with CPU, RAM sparklines & journal", "role": "shared"},
            {"type": "genui", "label": "Try: Tabbed Admin Cockpit", "tone": "primary", "prompt": "build an all-in-one tabbed admin cockpit", "role": "shared"},
            {"type": "cli", "label": "Inspect Active Blueprint", "tone": "emerald", "command": "ui status", "role": "shared"},
        ],
    },
    5: {
        "id": "cli_console",
        "short_title": "CLI Dropdown Console",
        "tone": "emerald",
        "keywords": [
            "cli", "console", "dropdown", "terminal", "ctrl+`", "pipe", "pipes", "grep",
            "head", "tail", "count", "keys", "autocomplete", "tab", "man", "explain",
            "apropos", "topics", "runbook", "runbooks", "slash", "/help", "/doctor", "history",
        ],
        "try_actions": [
            {"type": "cli", "label": "Open CLI: help", "tone": "emerald", "command": "help", "role": "shared"},
            {"type": "cli", "label": "Try Pipe: skills | count", "tone": "cyan", "command": "skills | count", "role": "shared"},
            {"type": "cli", "label": "List Runbooks", "tone": "primary", "command": "runbook list", "role": "shared"},
        ],
    },
    6: {
        "id": "ai_sniper",
        "short_title": "AI Engines & Sniper",
        "tone": "cyan",
        "keywords": [
            "ai", "sniper", "ollama", "gemma", "qwen", "gemini", "claude", "openai", "gpt",
            "byok", "cloud", "deterministic", "hybrid", "engine", "model", "models",
            "atlas", "3-class", "craft", "/craft", "abstain", "abstention", "drills", "gaps",
            "knowledgebank", "as is", "api key",
        ],
        "try_actions": [
            {"type": "cli", "label": "Check AI Engine Status", "tone": "cyan", "command": "ai status", "role": "shared"},
            {"type": "preset", "label": "Open Sniper AI Cockpit", "tone": "emerald", "preset": "sniper_ops", "role": "host"},
            {"type": "cli", "label": "List Sniper Operations", "tone": "primary", "command": "sniper ops", "role": "host"},
            {"type": "cli", "label": "Check Installed Models", "tone": "emerald", "command": "models", "role": "shared"},
        ],
    },
    7: {
        "id": "fleet_ops",
        "short_title": "Fleet, C2, Tunnels & MobileMan",
        "tone": "emerald",
        "keywords": [
            "fleet", "hive", "c2", "ed25519", "posture", "normal", "elevated", "containment",
            "attest", "attestation", "pair", "pairing", "frit-", "revoke", "tier", "tier 0",
            "lkg", "rollback", "health gate", "node update", "bashcraft", "tunnel", "ssh",
            "pop-up", "file drop", "drag and drop", "one-way", "rsync", "mobileman", "phone",
            "pwa", "qr", "wan", "relay", "8791", "8790",
        ],
        "try_actions": [
            {"type": "cli", "label": "Check Fleet Status", "tone": "cyan", "command": "fleet status", "role": "shared"},
            {"type": "preset", "label": "Updates & Rollback Center", "tone": "gold", "preset": "fleet_updates_rollback", "role": "host"},
            {"type": "preset", "label": "BashCraft & Tunnels", "tone": "emerald", "preset": "bashcraft_ops", "role": "host"},
            {"type": "preset", "label": "MobileMan & WAN Reach", "tone": "primary", "preset": "mobileman_reach", "role": "host"},
        ],
    },
    8: {
        "id": "symbols",
        "short_title": "Symbols, Colors & Shortcuts",
        "tone": "gold",
        "keywords": [
            "symbol", "symbols", "glyph", "glyphs", "icon", "icons", "dot", "gear", "badge",
            "pill", "color", "colors", "emerald", "cyan", "gold", "red", "shortcut",
            "shortcuts", "keyboard", "hotkey", "4 6 12", "wildcard", "asterisk", "arrow",
            "legend", "what does the icon", "what does this symbol",
        ],
        "try_actions": [
            {"type": "cli", "label": "Print CLI Symbol Legend", "tone": "gold", "command": "guide", "role": "shared"},
            {"type": "guide", "label": "Acronym Glossary (A-Z)", "tone": "cyan", "section": "acronyms", "mode": "drawer", "role": "shared"},
        ],
    },
    9: {
        "id": "acronyms",
        "short_title": "Acronyms & Glossary (A–Z)",
        "tone": "cyan",
        "keywords": [
            "acronym", "acronyms", "glossary", "dictionary", "meaning", "stand for", "stands for",
            "what is", "what does", "define", "definition", "hud", "c2", "lkg", "byok", "pkexec",
            "edr", "fim", "hmac", "ttl", "ufw", "usbguard", "pwa", "wan", "lan", "wal", "sft",
            "gbnf", "rx", "tx", "vram", "sftp", "webshield", "bridge",
        ],
        "try_actions": [
            {"type": "cli", "label": "Open CLI Glossary", "tone": "cyan", "command": "guide acronyms", "role": "shared"},
            {"type": "guide", "label": "Symbols & Colors", "tone": "gold", "section": "symbols", "mode": "drawer", "role": "shared"},
        ],
    },
    10: {
        "id": "guardrails_faq",
        "short_title": "Guardrails & Troubleshooting",
        "tone": "gold",
        "keywords": [
            "guardrail", "guardrails", "safety", "blocked", "why blocked", "approval",
            "approval card", "pkexec", "password", "root", "troubleshoot", "troubleshooting",
            "faq", "error", "tampered", "ledger", "throttled", "offline", "standalone",
            "zero-shell", "shell=false", "forbidden", "help", "problem", "fix",
        ],
        "try_actions": [
            {"type": "cli", "label": "List Pending Approvals", "tone": "gold", "command": "approvals", "role": "shared"},
            {"type": "cli", "label": "Verify Audit Ledger", "tone": "emerald", "command": "audit verify", "role": "shared"},
            {"type": "cli", "label": "Run Doctor Check", "tone": "cyan", "command": "doctor", "role": "shared"},
        ],
    },
}

SECTION_ID_ORDER: Tuple[str, ...] = tuple(SECTION_META[n]["id"] for n in sorted(SECTION_META))
SECTION_ID_TO_NUM: Dict[str, int] = {meta["id"]: num for num, meta in SECTION_META.items()}

_CACHE: Dict[str, Any] = {"key": None, "data": None}


def locate_user_guide_path() -> Optional[Path]:
    """Find `UNITY_HUD_USERS_GUIDE.md` across repo, /opt install, and .deb doc paths."""
    candidates = (
        REPO_ROOT / "docs" / "UNITY_HUD_USERS_GUIDE.md",
        Path("/opt/sentinel-healer/docs/UNITY_HUD_USERS_GUIDE.md"),
        Path("/usr/share/doc/fritshield-unity-host/UNITY_HUD_USERS_GUIDE.md"),
        Path("/usr/share/doc/fritshield-unity-node/UNITY_HUD_USERS_GUIDE.md"),
        Path("/usr/share/doc/fritshield-unity/UNITY_HUD_USERS_GUIDE.md"),
    )
    for cand in candidates:
        try:
            if cand.is_file() and not cand.is_symlink():
                return cand
        except OSError:
            continue
    return None


def _strip_md_inline(text: str) -> str:
    s = str(text or "")
    s = s.replace(r"\|", "|")
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    s = re.sub(r"\*\*`([^`]+)`\*\*", r"\1", s)
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"\1", s)
    s = re.sub(r"\*([^*]+)\*", r"\1", s)
    s = re.sub(r"\s+", " ", s)
    return s.strip()


def _parse_markdown_tables(md_text: str) -> List[Dict[str, str]]:
    """Extracts 2- or 3-column markdown tables into `{term, meaning, extra}` records."""
    rows: List[Dict[str, str]] = []
    lines = md_text.splitlines()
    in_table = False
    for line in lines:
        s = line.strip()
        if not s.startswith("|") or not s.endswith("|"):
            in_table = False
            continue
        inner = s[1:-1]
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", inner)]
        if len(cells) < 2:
            continue
        if all(re.fullmatch(r"[:\-\s]+", c) for c in cells):
            in_table = True
            continue
        if not in_table:
            # Header row
            continue
        term = _strip_md_inline(cells[0])
        meaning = _strip_md_inline(cells[1])
        extra = _strip_md_inline(cells[2]) if len(cells) >= 3 else ""
        if term and meaning:
            rows.append({"term": term, "meaning": meaning, "extra": extra})
    return rows


def _extract_section_summary_and_bullets(body: str) -> Tuple[str, List[str], List[Dict[str, str]]]:
    summary = ""
    bullets: List[str] = []
    subsections: List[Dict[str, str]] = []

    current_sub_title: Optional[str] = None
    current_sub_lines: List[str] = []

    def _flush_sub() -> None:
        nonlocal current_sub_title, current_sub_lines
        if current_sub_title:
            excerpt_parts: List[str] = []
            for ln in current_sub_lines:
                clean = _strip_md_inline(ln.lstrip("-* "))
                if clean and not clean.startswith("|") and not clean.startswith("```"):
                    excerpt_parts.append(clean)
                if len(" ".join(excerpt_parts)) >= 280:
                    break
            subsections.append(
                {
                    "title": _strip_md_inline(current_sub_title),
                    "excerpt": (" ".join(excerpt_parts))[:320],
                }
            )
        current_sub_title = None
        current_sub_lines = []

    in_code = False
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if line.startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        if line.startswith("### "):
            _flush_sub()
            current_sub_title = line[4:].strip()
            continue
        if current_sub_title is not None:
            if line:
                current_sub_lines.append(line)
        else:
            if not summary and line and not line.startswith(("|", "-", "*", ">", "#")):
                summary = _strip_md_inline(line)[:260]

        if line.startswith(("- ", "* ")) and len(bullets) < 8:
            b = _strip_md_inline(line[2:])
            if len(b) >= 12:
                bullets.append(b[:200])

    _flush_sub()
    if not summary and subsections:
        summary = subsections[0]["excerpt"][:240]
    if not summary and bullets:
        summary = bullets[0][:240]
    return summary, bullets[:6], subsections[:10]


def _build_fallback_index() -> Dict[str, Any]:
    """Safe offline fallback if the markdown file is absent in an ephemeral test root."""
    sections: List[Dict[str, Any]] = []
    for num in sorted(SECTION_META):
        meta = SECTION_META[num]
        sections.append(
            {
                "id": meta["id"],
                "number": num,
                "title": f"{num}. {meta['short_title']}",
                "short_title": meta["short_title"],
                "tone": meta["tone"],
                "summary": f"Interactive FritShield Unity HUD guidance for {meta['short_title']}.",
                "bullets": [f"Use CLI `guide` or the Coach drawer to explore {meta['short_title']}."],
                "subsections": [],
                "table_rows": [],
                "keywords": list(meta["keywords"]),
                "try_actions": copy.deepcopy(meta["try_actions"]),
                "excerpt": "",
            }
        )
    return {
        "source_path": None,
        "sections": sections,
        "by_id": {s["id"]: s for s in sections},
        "terms": [
            {"term": "HUD", "meaning": "Heads-Up Display — centralized local control center on 127.0.0.1:8797.", "section_id": "acronyms"},
            {"term": "GenUI", "meaning": "Generative UI v2 — declarative JSON layout engine with 16 primitives and 16 widgets.", "section_id": "acronyms"},
            {"term": "LKG", "meaning": "Last-Known-Good pre-upgrade .deb/git snapshot for automatic Health Gate or 1-click remote rollback.", "section_id": "acronyms"},
            {"term": "C2", "meaning": "Ed25519 cryptographically signed Host-only Command & Control directives.", "section_id": "acronyms"},
            {"term": "BYOK", "meaning": "Bring Your Own Key — optional Gemini, Claude, or OpenAI key stored 0600 locally.", "section_id": "acronyms"},
            {"term": "PKEXEC", "meaning": "Linux desktop PolicyKit password prompt for approved root actions.", "section_id": "acronyms"},
            {"term": "BRIDGE", "meaning": "Read-only Host bridge snapshot (/run/sentinel-console-bridge/snapshot.json).", "section_id": "acronyms"},
        ],
    }


def load_user_guide_index(*, guide_path: Optional[Path] = None) -> Dict[str, Any]:
    """Parse and cache `UNITY_HUD_USERS_GUIDE.md` into structured sections and term glossaries."""
    path = guide_path or locate_user_guide_path()
    if path is None or not path.is_file():
        return _build_fallback_index()

    try:
        st = path.stat()
        cache_key = (str(path.resolve()), st.st_mtime_ns, st.st_size)
    except OSError:
        return _build_fallback_index()

    if _CACHE.get("key") == cache_key and isinstance(_CACHE.get("data"), dict):
        return _CACHE["data"]

    raw = path.read_text(encoding="utf-8", errors="replace")
    # Split on `## <N>. <Title>` headings
    matches = list(re.finditer(r"^##\s+(\d+)\.\s+(.+?)\s*$", raw, re.MULTILINE))
    sections: List[Dict[str, Any]] = []
    terms: List[Dict[str, str]] = []

    for idx, m in enumerate(matches):
        num = int(m.group(1))
        if num not in SECTION_META:
            continue
        meta = SECTION_META[num]
        title = _strip_md_inline(m.group(2))
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw)
        body = raw[start:end].strip()

        summary, bullets, subsections = _extract_section_summary_and_bullets(body)
        table_rows = _parse_markdown_tables(body)
        if meta["id"] in ("symbols", "acronyms"):
            for tr in table_rows:
                terms.append(
                    {
                        "term": tr["term"],
                        "meaning": tr["meaning"],
                        "extra": tr.get("extra", ""),
                        "section_id": meta["id"],
                    }
                )

        plain_excerpt = _strip_md_inline(re.sub(r"```[\s\S]*?```", "", body))[:900]
        sections.append(
            {
                "id": meta["id"],
                "number": num,
                "title": f"{num}. {title}",
                "short_title": meta["short_title"],
                "tone": meta["tone"],
                "summary": summary or f"Guide section {num}: {title}",
                "bullets": bullets,
                "subsections": subsections,
                "table_rows": table_rows[:40],
                "keywords": list(meta["keywords"]),
                "try_actions": copy.deepcopy(meta["try_actions"]),
                "excerpt": plain_excerpt,
            }
        )

    if not sections:
        return _build_fallback_index()

    data = {
        "source_path": str(path),
        "sections": sections,
        "by_id": {s["id"]: s for s in sections},
        "terms": terms,
    }
    _CACHE["key"] = cache_key
    _CACHE["data"] = data
    return data


def _filter_actions_for_role(
    actions: List[Dict[str, Any]],
    *,
    role: str,
    allowed_skill_ids: Optional[Set[str]] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for act in actions:
        arole = str(act.get("role") or "shared")
        if arole != "shared" and arole != role:
            continue
        clean = {k: v for k, v in act.items() if k != "role"}
        if clean.get("type") == "skill" and allowed_skill_ids is not None:
            if clean.get("skill_id") not in allowed_skill_ids:
                continue
        out.append(clean)
    return out


def list_guide_sections(*, role: str = "host", allowed_skill_ids: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
    idx = load_user_guide_index()
    result: List[Dict[str, Any]] = []
    for s in idx["sections"]:
        result.append(
            {
                "id": s["id"],
                "number": s["number"],
                "title": s["title"],
                "short_title": s["short_title"],
                "tone": s["tone"],
                "summary": s["summary"],
                "subsection_count": len(s["subsections"]),
                "try_actions": _filter_actions_for_role(s["try_actions"], role=role, allowed_skill_ids=allowed_skill_ids),
            }
        )
    return result


def get_guide_section(
    section_id: str,
    *,
    role: str = "host",
    allowed_skill_ids: Optional[Set[str]] = None,
) -> Optional[Dict[str, Any]]:
    idx = load_user_guide_index()
    key = str(section_id or "").strip().lower().replace("-", "_")
    # Allow numeric lookup ("1".."10") or partial alias
    if key.isdigit() and int(key) in SECTION_META:
        key = SECTION_META[int(key)]["id"]
    sec = idx["by_id"].get(key)
    if sec is None:
        # Try loose alias match on id or short_title
        for sid, cand in idx["by_id"].items():
            if key and (key in sid or key in cand["short_title"].lower()):
                sec = cand
                break
    if sec is None:
        return None
    item = copy.deepcopy(sec)
    item["try_actions"] = _filter_actions_for_role(item["try_actions"], role=role, allowed_skill_ids=allowed_skill_ids)
    return item


def lookup_guide_term(query: str) -> Optional[Dict[str, str]]:
    """Exact or close acronym/symbol definition lookup from Sections 8 & 9 of the User's Guide."""
    q = str(query or "").strip()
    if not q:
        return None
    idx = load_user_guide_index()
    q_low = q.lower()
    # Friendly aliases for non-ASCII glyphs so users can ask in plain English
    glyph_aliases = {
        "gear": "⚙",
        "cog": "⚙",
        "green dot": "●",
        "emerald dot": "●",
        "circle": "●",
        "dropzone": "⇧",
        "caret": "▾",
        "braces": "{ }",
        "curly braces": "{ }",
        "asterisk": "*",
        "wildcard": "*",
        "pipe": "|",
    }
    for alias, glyph in glyph_aliases.items():
        if alias in q_low:
            for row in idx.get("terms") or []:
                if glyph in row["term"]:
                    return row

    # Extract candidate token from "what does X mean?", "what is X?", "explain X", "define X"
    m_def = re.search(
        r"(?:what\s+(?:does|is|are)\s+(?:the\s+)?|explain\s+(?:the\s+)?|define\s+|meaning\s+of\s+(?:the\s+)?)"
        r"([A-Za-z0-9_/@:.*+-]{2,28})(?:\s+(?:mean|stand\s+for|icon|symbol|badge|pill|button|banner))?",
        q,
        re.IGNORECASE,
    )
    stop_words = {
        "what", "does", "mean", "this", "that", "stand", "for", "explain", "define",
        "guide", "help", "show", "about", "the", "icon", "symbol", "acronym", "how",
        "check", "eating", "space", "disk", "file", "files", "open", "list", "using",
        "enter", "escape", "tab", "click", "button", "banner", "mode", "work", "works",
        "where", "when", "why", "who", "from", "into", "with", "your", "there",
    }
    cand_tokens: List[str] = []
    if m_def:
        tok = m_def.group(1).strip("?.,!`'\" ").lower()
        if tok and tok not in stop_words:
            cand_tokens.append(tok)
    # Also check short standalone tokens in the query (prioritizing acronyms/technical tokens)
    for tok in re.findall(r"[A-Za-z0-9_/*@:{}-]{2,24}", q):
        tl = tok.lower()
        if tl not in stop_words and tl not in cand_tokens:
            cand_tokens.append(tl)

    best: Optional[Tuple[int, Dict[str, str]]] = None
    for row in idx.get("terms") or []:
        t_low = row["term"].lower()
        # Split multi-label cells like "EDR / FIM" or "4 / 6 / 12"
        sub_terms = [p.strip() for p in re.split(r"[/,()]+", t_low) if p.strip()]
        score = 0
        if q_low == t_low or q_low in sub_terms:
            score = 100
        else:
            for ct in cand_tokens:
                if ct == t_low or ct in sub_terms:
                    score = max(score, 90)
                elif len(ct) >= 4 and (t_low.startswith(ct) or ct in sub_terms):
                    score = max(score, 60)
        if score > 0 and (best is None or score > best[0]):
            best = (score, row)
    return best[1] if best else None


def search_user_guide(
    query: str,
    *,
    role: str = "host",
    allowed_skill_ids: Optional[Set[str]] = None,
    limit: int = 5,
) -> Dict[str, Any]:
    """Search across User's Guide sections, subsections, symbols, and A–Z acronyms."""
    q = str(query or "").strip()
    idx = load_user_guide_index()
    if not q:
        return {
            "ok": True,
            "query": "",
            "term_match": None,
            "matches": list_guide_sections(role=role, allowed_skill_ids=allowed_skill_ids)[:limit],
        }

    term_match = lookup_guide_term(q)
    q_low = q.lower()
    words = [
        w
        for w in re.findall(r"[a-z0-9_@*+-]{2,}", q_low)
        if w not in ("how", "does", "what", "the", "this", "that", "for", "with", "can", "you", "show", "tell", "about", "mean", "help", "guide", "please", "need")
    ]
    if not words:
        words = [q_low]

    scored: List[Tuple[int, Dict[str, Any]]] = []
    for sec in idx["sections"]:
        score = 0
        if q_low == sec["id"] or q_low in sec["short_title"].lower():
            score += 40
        for kw in sec["keywords"]:
            if kw in q_low:
                score += 12 if " " in kw else 7
            elif any(w == kw for w in words):
                score += 8
        hay_title = (sec["title"] + " " + sec["summary"]).lower()
        hay_sub = " ".join(sub["title"] + " " + sub["excerpt"] for sub in sec["subsections"]).lower()
        hay_tbl = " ".join(r["term"] + " " + r["meaning"] for r in sec["table_rows"]).lower()
        for w in words:
            if w in hay_title:
                score += 5
            if w in hay_sub:
                score += 3
            if w in hay_tbl:
                score += 4
        if term_match and sec["id"] == term_match.get("section_id"):
            score += 25
        if score > 0:
            scored.append((score, sec))

    scored.sort(key=lambda pair: (-pair[0], pair[1]["number"]))
    matches = []
    for sc, sec in scored[: max(1, min(10, limit))]:
        matches.append(
            {
                "id": sec["id"],
                "number": sec["number"],
                "title": sec["title"],
                "short_title": sec["short_title"],
                "tone": sec["tone"],
                "score": sc,
                "summary": sec["summary"],
                "bullets": sec["bullets"][:4],
                "try_actions": _filter_actions_for_role(sec["try_actions"], role=role, allowed_skill_ids=allowed_skill_ids),
            }
        )

    # Also return top matching table terms (symbols/acronyms)
    matching_terms: List[Dict[str, str]] = []
    for row in idx.get("terms") or []:
        hay = (row["term"] + " " + row["meaning"] + " " + row.get("extra", "")).lower()
        if q_low in hay or all(w in hay for w in words[:3]):
            matching_terms.append(row)
        if len(matching_terms) >= 8:
            break

    return {
        "ok": True,
        "query": q,
        "term_match": term_match,
        "matching_terms": matching_terms,
        "matches": matches,
    }


def recommend_section_for_state(
    state: Dict[str, Any],
    *,
    page: str = "deck",
) -> Dict[str, str]:
    """
    Contextually matches the user's current HUD state (active GenUI blueprint,
    pending approvals, active BashCraft tunnels, comms view, Host vs. Node role)
    to the single most helpful User's Guide section and a short sticky-button hint.
    """
    role = str(state.get("role") or "host")
    approvals = state.get("approvals") or []
    remote_sessions = state.get("remote_sessions") or []
    bp = state.get("blueprint") if isinstance(state.get("blueprint"), dict) else {}
    bp_name = str(bp.get("name") or "").lower()
    widgets = bp.get("widgets") or []
    w_types = {str(w.get("type") or "") for w in widgets if isinstance(w, dict)}
    comp_kinds = {
        str(c.get("kind") or "")
        for w in widgets
        if isinstance(w, dict)
        for c in (w.get("components") or [])
        if isinstance(c, dict)
    }

    if approvals:
        return {
            "section_id": "guardrails_faq",
            "hint": f"{len(approvals)} Approval Pending — Learn Why",
            "reason": "An operator Approval Card is waiting for your review.",
            "tone": "gold",
        }
    if remote_sessions:
        return {
            "section_id": "fleet_ops",
            "hint": "Active Tunnel — Learn BashCraft",
            "reason": "An ephemeral BashCraft LAN SSH tunnel lease is active.",
            "tone": "emerald",
        }
    if page == "comms":
        return {
            "section_id": "visual_tour",
            "hint": "Learn: Fleet Chat & @mentions",
            "reason": "You are viewing the Fleet Comms & Logs room.",
            "tone": "cyan",
        }
    if "sniper" in bp_name or "diff_view" in comp_kinds:
        return {
            "section_id": "ai_sniper",
            "hint": "Learn: Sniper AI & Atlas",
            "reason": "Sniper AI Cockpit is active.",
            "tone": "cyan",
        }
    if "rollback" in bp_name or "health gate" in bp_name:
        return {
            "section_id": "fleet_ops",
            "hint": "Learn: LKG & 1-Click Rollback",
            "reason": "Updates & Rollback workspace is active.",
            "tone": "gold",
        }
    if "bashcraft" in bp_name or "tunnel" in bp_name or "file_drop" in comp_kinds:
        return {
            "section_id": "fleet_ops",
            "hint": "Learn: BashCraft & File Drop",
            "reason": "BashCraft & Remote Tunnel workspace is active.",
            "tone": "emerald",
        }
    if "mobileman" in bp_name or "mobileman_reach" in w_types:
        return {
            "section_id": "fleet_ops",
            "hint": "Learn: MobileMan LAN & WAN",
            "reason": "MobileMan Reach workspace is active.",
            "tone": "cyan",
        }
    if "incident" in bp_name or "fleet" in bp_name or "c2" in bp_name or "war room" in bp_name:
        return {
            "section_id": "fleet_ops",
            "hint": "Learn: Fleet & Ed25519 C2",
            "reason": "Fleet / Incident C2 workspace is active.",
            "tone": "gold",
        }
    if "ai" in bp_name or "webshield" in bp_name or "knowledge_trainer_studio" in w_types:
        return {
            "section_id": "ai_sniper",
            "hint": "Learn: AI Engines & Drills",
            "reason": "AI & WebShield Studio is active.",
            "tone": "cyan",
        }
    if bp_name.startswith(("generated:", "runbook:")) or "(refined)" in bp_name:
        return {
            "section_id": "genui",
            "hint": "Learn: Adaptive GenUI v2",
            "reason": "A custom GenUI v2 workspace is active.",
            "tone": "cyan",
        }
    if role == "node" or "minimal" in bp_name:
        return {
            "section_id": "mental_model",
            "hint": "Learn: Node Edition HUD",
            "reason": "Workstation Node Edition workspace is active.",
            "tone": "cyan",
        }
    return {
        "section_id": "visual_tour",
        "hint": "Guide: HUD Visual Tour",
        "reason": "Unity Command Center is active — click anytime to learn as you go.",
        "tone": "cyan",
    }


def build_guide_genui_widget(
    section_id: str,
    *,
    role: str = "host",
    allowed_skill_ids: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """
    Build a CSP-safe, zero-XSS GenUI v2 `composed` Interactive Training & User Guide
    panel for the requested section so users can learn side-by-side in the live grid.
    """
    sec = get_guide_section(section_id, role=role, allowed_skill_ids=allowed_skill_ids)
    if sec is None:
        sec = get_guide_section("visual_tour", role=role, allowed_skill_ids=allowed_skill_ids)
    assert sec is not None

    # Tab 1: Walkthrough & Key Concepts
    walkthrough_comps: List[Dict[str, Any]] = [
        {
            "kind": "callout",
            "tone": sec["tone"],
            "title": f"Section {sec['number']} — {sec['short_title']}",
            "text": sec["summary"][:340],
        }
    ]
    if sec["subsections"]:
        walkthrough_comps.append(
            {
                "kind": "kv_list",
                "rows": [
                    {
                        "key": sub["title"][:60],
                        "value": (sub["excerpt"] or "See full User's Guide for details.")[:118],
                        "tone": sec["tone"],
                    }
                    for sub in sec["subsections"][:8]
                ],
            }
        )
    elif sec["bullets"]:
        walkthrough_comps.append(
            {
                "kind": "kv_list",
                "rows": [
                    {"key": f"Tip {i}", "value": b[:118], "tone": sec["tone"]}
                    for i, b in enumerate(sec["bullets"][:6], start=1)
                ],
            }
        )

    # Tab 2: Hands-On Practice
    try_actions = sec["try_actions"][:5]
    steps = []
    for idx_b, b in enumerate(sec["bullets"][:4], start=1):
        step_obj: Dict[str, Any] = {
            "title": f"Step {idx_b}",
            "detail": b[:190],
        }
        if idx_b - 1 < len(try_actions):
            step_obj["action"] = try_actions[idx_b - 1]
        steps.append(step_obj)

    practice_comps: List[Dict[str, Any]] = []
    if steps:
        practice_comps.append({"kind": "stepper", "steps": steps})
    if try_actions:
        practice_comps.append({"kind": "action_bar", "actions": try_actions})
    practice_comps.append(
        {
            "kind": "cli_snippet",
            "title": "Try in the CLI Dropdown (Ctrl+`)",
            "commands": [
                {"label": f"guide {sec['id']}", "command": f"guide {sec['id']}"},
                {"label": "topics", "command": "topics"},
                {"label": "help", "command": "help"},
            ],
        }
    )

    tabs: List[Dict[str, Any]] = [
        {"label": "Walkthrough", "components": walkthrough_comps},
        {"label": "Try It Live", "components": practice_comps},
    ]

    # Tab 3: Quick Reference Table (if section has tables, or pull top glossary terms)
    table_rows = sec.get("table_rows") or []
    if table_rows:
        tabs.append(
            {
                "label": "Quick Reference",
                "components": [
                    {
                        "kind": "data_table",
                        "source": "static",
                        "searchable": True,
                        "limit": 15,
                        "columns": [
                            {"key": "term", "label": "Item / Term", "badge": True},
                            {"key": "meaning", "label": "Plain-English Meaning"},
                        ],
                        "rows": [{"term": r["term"][:48], "meaning": r["meaning"][:140]} for r in table_rows[:15]],
                    }
                ],
            }
        )

    # Bottom navigation across sections
    next_num = (sec["number"] % 10) + 1
    next_id = SECTION_META[next_num]["id"]
    nav_bar = {
        "kind": "action_bar",
        "actions": [
            {"type": "guide", "label": "Open Full Coach Drawer", "tone": "cyan", "section": sec["id"], "mode": "drawer"},
            {"type": "guide", "label": f"Pin Next: {SECTION_META[next_num]['short_title']}", "tone": "emerald", "section": next_id, "mode": "pin"},
            {"type": "guide", "label": "Symbols & Colors", "tone": "gold", "section": "symbols", "mode": "drawer"},
            {"type": "guide", "label": "Acronyms (A-Z)", "tone": "primary", "section": "acronyms", "mode": "drawer"},
        ],
    }

    return {
        "id": "w_guide_coach",
        "type": "composed",
        "title": f"Interactive User Guide: {sec['short_title']}",
        "subtitle": f"Section {sec['number']}/10 from UNITY_HUD_USERS_GUIDE.md • Click × anytime to dismiss (Undo supported)",
        "col_span": 12,
        "components": [
            {"kind": "tabs", "tabs": tabs},
            nav_bar,
        ],
    }


def manifest_guide_into_blueprint(
    current_bp: Dict[str, Any],
    section_id: str,
    *,
    role: str = "host",
    allowed_skill_ids: Optional[Set[str]] = None,
    mode: str = "pin",
) -> Dict[str, Any]:
    """
    Manifest a User's Guide section directly into the active GenUI v2 workspace:
    - `mode="pin"` (default): inserts or updates the Guide Coach card at the top of the
      current workspace without discarding the user's existing panels.
    - `mode="replace"`: creates a focused Guide & Training workspace.
    """
    guide_widget = build_guide_genui_widget(section_id, role=role, allowed_skill_ids=allowed_skill_ids)
    sec = get_guide_section(section_id, role=role, allowed_skill_ids=allowed_skill_ids)
    sec_label = sec["short_title"] if sec else "HUD Guide"

    if mode == "replace":
        raw_bp = {
            "name": f"Training Guide: {sec_label}",
            "description": f"Interactive walkthrough of Section {sec['number'] if sec else ''} ({sec_label}).",
            "rationale": f"Manifested interactive User's Guide section '{sec_label}' in GenUI v2.",
            "suggested_followups": [
                "add a chart of fleet attestation",
                "add a searchable audit log table",
            ],
            "widgets": [guide_widget],
        }
    else:
        existing = [
            copy.deepcopy(w)
            for w in (current_bp.get("widgets") or [])
            if isinstance(w, dict)
            and w.get("id") != "w_guide_coach"
            and not str(w.get("title") or "").startswith("Interactive User Guide:")
        ]
        # Keep within validate_genui_blueprint's max-12-widgets cap
        widgets = [guide_widget] + existing[:11]
        base_name = str(current_bp.get("name") or "Unity Command Center")
        raw_bp = {
            "name": base_name,
            "description": str(current_bp.get("description") or ""),
            "rationale": f"Pinned User's Guide section '{sec_label}' to your active workspace (click × or Undo to hide).",
            "suggested_followups": list(current_bp.get("suggested_followups") or [])[:4],
            "widgets": widgets,
        }
    return validate_genui_blueprint(raw_bp, allowed_skill_ids=allowed_skill_ids)


def is_user_guide_help_request(text: str) -> bool:
    """
    Detect when a user is asking for guidance, clarification of HUD symbols/acronyms/features,
    or help navigating FritShield Unity — while avoiding false positives on direct operational
    or Linux CLI command asks (e.g. 'how do I check disk space in /var/log').
    """
    clean = str(text or "").strip()
    if not clean or clean.startswith("/"):
        return False
    low = clean.lower()

    # Never hijack explicit operational mutations or Linux CLI / filesystem command asks
    if re.match(r"^\s*(?:restart|unmask|stop|start|run|execute|scan|attest|revoke|send|upload|transfer|approve|reject|rollback|update|pull|dispatch|build|create|generate|design|add|remove)\b", low):
        return False
    if any(
        tok in low
        for tok in (
            "/var/log", "/tmp", "/etc/", "/home", "eating space", "disk space", "large file", "big file",
            "lsblk", "findmnt", "lsof", "resolvectl", "ip neigh", "ip route", "dmesg", "journalctl",
            "apt-get", "dpkg", "nvidia-smi", "listening port", "open port", "established connection",
        )
    ) or re.search(r"\b(?:give\s+me\s+(?:a|the)\s+command|what\s+command|command\s+(?:to|for))\b", low):
        return False

    # 1. Explicit guide / help / tutorial / lost / manual triggers
    if re.search(
        r"\b(?:user(?:'s|s)?\s+guide|hud\s+guide|open\s+(?:the\s+)?guide|show\s+(?:me\s+)?(?:the\s+)?guide|"
        r"i(?:'m|\s+am)\s+lost|i\s+need\s+help|help\s+me\s+(?:understand|learn|use|navigate)|"
        r"train\s+me|teach\s+me|walk\s+me\s+through|tutorial|glossary|legend|"
        r"how\s+(?:does|do)\s+(?:this|the)\s+(?:hud|unity|genui|dashboard|interface)\s+work)\b",
        low,
    ):
        return True

    # 2. Acronym / symbol / HUD feature definition questions ("what does LKG mean?", "what is PKEXEC?", "explain BRIDGE", "what does the gold banner mean?")
    if re.search(
        r"\b(?:what\s+(?:does|is|are)\s+|what\s+do\s+|explain\s+|define\s+|meaning\s+of\s+|stand(?:s)?\s+for\b)",
        low,
    ):
        hud_concepts = (
            "hud", "genui", "sniper", "c2", "lkg", "byok", "pkexec", "edr", "fim",
            "hmac", "ed25519", "ttl", "bridge", "bashcraft", "mobileman", "webshield",
            "tier 0", "tier 1", "tier 2", "tier 3", "sandbox", "live mode", "pull-only",
            "approval", "gold banner", "emerald banner", "green dot", "gear icon",
            "vitals", "preset", "presets", "ledger", "attestation", "posture", "containment",
            "elevated", "war room", "file drop", "one-way", "symbol", "symbols", "acronym",
            "acronyms", "color", "colors", "pill", "badge", "shortcut", "shortcuts",
            "cli dropdown", "blueprint", "pipe", "pipes", "runbook", "workstation_throttled",
            "401", "cookie", "session", "paired", "pairing", "ufw", "usbguard", "wal", "pwa", "wan",
        )
        if any(c in low for c in hud_concepts):
            return True
        if lookup_guide_term(clean) is not None:
            return True

    # 3. "How do I <HUD workflow>?"
    if re.search(r"\bhow\s+(?:do\s+i|to|can\s+i)\b", low):
        hud_workflows = (
            "hud", "genui", "reshape", "customize", "save view", "undo", "redo", "resize",
            "preset", "cli", "dropdown", "shortcut", "pair", "pairing", "workstation",
            "mobileman", "phone", "qr", "wan", "bashcraft", "tunnel", "file drop", "drag and drop",
            "rollback", "lkg", "approval", "pkexec", "byok", "api key", "switch model", "ai engine",
            "sniper", "c2", "posture", "fleet chat", "mention", "runbook", "blueprint",
        )
        if any(w in low for w in hud_workflows):
            return True

    # 4. Short standalone help prompts ("help", "help me", "guide", "guide me")
    if low in ("help", "help!", "help me", "guide", "guide me", "user guide", "users guide", "manual", "symbols", "acronyms"):
        return True

    return False


def build_guide_ai_response(
    query: str,
    *,
    role: str = "host",
    allowed_skill_ids: Optional[Set[str]] = None,
    provider: str = "unity_guide_coach",
) -> Dict[str, Any]:
    """
    Generate a concise, grounded plain-English answer from `UNITY_HUD_USERS_GUIDE.md`
    plus clickable GenUI `suggested_actions` to open the exact section in the Coach Drawer
    or manifest it right into the active GenUI grid!
    """
    search = search_user_guide(query, role=role, allowed_skill_ids=allowed_skill_ids, limit=3)
    term_hit = search.get("term_match")
    matches = search.get("matches") or []

    if term_hit:
        sec_id = term_hit.get("section_id") or "acronyms"
        sec = get_guide_section(sec_id, role=role, allowed_skill_ids=allowed_skill_ids)
        extra = f" ({term_hit['extra']})" if term_hit.get("extra") else ""
        reply = f"**{term_hit['term']}**: {term_hit['meaning']}{extra}"
        detail_lines = [
            f"USER'S GUIDE LOOKUP — {term_hit['term']}",
            f"  Meaning : {term_hit['meaning']}",
        ]
        if term_hit.get("extra"):
            detail_lines.append(f"  Context : {term_hit['extra']}")
        if sec:
            detail_lines.append(f"  Section : {sec['title']} (docs/UNITY_HUD_USERS_GUIDE.md)")
        sec_short = sec["short_title"] if sec else "Glossary"
        actions: List[Dict[str, Any]] = [
            {"type": "guide", "label": f"Open Guide: {sec_short}", "tone": "cyan", "section": sec_id, "mode": "drawer", "query": term_hit["term"]},
            {"type": "guide", "label": "Manifest in GenUI Grid", "tone": "emerald", "section": sec_id, "mode": "pin"},
        ]
        if sec:
            actions.extend(sec["try_actions"][:2])
        return {
            "ok": True,
            "provider": provider,
            "intent": "guide_help",
            "guide_section": sec_id,
            "reply": reply,
            "output": "\n".join(detail_lines),
            "suggested_actions": actions[:5],
        }

    if matches:
        top = matches[0]
        sec = get_guide_section(top["id"], role=role, allowed_skill_ids=allowed_skill_ids)
        assert sec is not None
        reply = f"Guide Section {sec['number']} ({sec['short_title']}): {sec['summary']}"
        out_lines = [
            f"USER'S GUIDE — {sec['title']}",
            "=" * 60,
            sec["summary"],
            "",
        ]
        if sec["bullets"]:
            out_lines.append("KEY TAKEAWAYS:")
            for b in sec["bullets"][:5]:
                out_lines.append(f"  - {b}")
        elif sec["subsections"]:
            out_lines.append("SECTIONS COVERED:")
            for sub in sec["subsections"][:5]:
                out_lines.append(f"  - {sub['title']}: {sub['excerpt'][:140]}")
        out_lines.append("")
        out_lines.append("Tip: Click 'Open Guide' to read in the Coach drawer, or 'Manifest in GenUI Grid' to pin this section side-by-side.")

        actions = [
            {"type": "guide", "label": f"Open Guide: {sec['short_title']}", "tone": "cyan", "section": sec["id"], "mode": "drawer"},
            {"type": "guide", "label": "Manifest in GenUI Grid", "tone": "emerald", "section": sec["id"], "mode": "pin"},
        ]
        actions.extend(sec["try_actions"][:2])
        return {
            "ok": True,
            "provider": provider,
            "intent": "guide_help",
            "guide_section": sec["id"],
            "reply": reply,
            "output": "\n".join(out_lines),
            "suggested_actions": actions[:5],
        }

    # General overview fallback
    sections = list_guide_sections(role=role, allowed_skill_ids=allowed_skill_ids)
    lines = ["FRITSHIELD UNITY HUD USER'S GUIDE (10 SECTIONS)", "=" * 60]
    for s in sections:
        lines.append(f"  {s['number']:2d}. [{s['id']:14}] {s['short_title']} — {s['summary'][:95]}")
    return {
        "ok": True,
        "provider": provider,
        "intent": "guide_help",
        "guide_section": "visual_tour",
        "reply": (
            "I have the full FritShield Unity HUD User's Guide ready! Ask about any symbol, acronym "
            "(e.g. LKG, C2, BYOK, PKEXEC, BRIDGE), GenUI recipe, or click the sticky Guide & Coach button."
        ),
        "output": "\n".join(lines),
        "suggested_actions": [
            {"type": "guide", "label": "Open Guide: Visual Tour", "tone": "cyan", "section": "visual_tour", "mode": "drawer"},
            {"type": "guide", "label": "Manifest Guide in Grid", "tone": "emerald", "section": "visual_tour", "mode": "pin"},
            {"type": "guide", "label": "Symbols & Colors", "tone": "gold", "section": "symbols", "mode": "drawer"},
            {"type": "guide", "label": "Acronyms (A-Z)", "tone": "primary", "section": "acronyms", "mode": "drawer"},
        ],
    }

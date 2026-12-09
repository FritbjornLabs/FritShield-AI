"""
Telegram Channel Administrator & Visual Awareness Scheduler for Sentinel Hands (agent_hands.py).

Modular desktop automation engine bundled with Sentinel Stack that lets `agent-hands`
(`hands`, `hands-tg`, `hands-ollama`, `hands-auto`) monitor and administer an open
Telegram Desktop channel autonomously — running completely locally on Gemma 4 ($0.00)
or with hybrid cloud fallback:
- Focuses Telegram Desktop on X11 (best-effort via xdotool) and keeps the session awake.
- Deterministically posts the operator's exact verbatim message (full UTF-8, emojis,
  accents, and multi-line support via clipboard paste with safe typing fallbacks).
- Supports repeating intervals (e.g., every 5m / 300s), specific local clock times
  (e.g., 22:00,22:30), or both combined.
- Tracks schedule state so `telegram_watch_and_wait` stays visually aware of channel
  activity between posts and never drops or paraphrases scheduled messages.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

try:
    from .security_utils import redact_secrets, redact_secrets_in_obj
except Exception:
    def redact_secrets(text: str, extra_secrets: Any = None) -> str:
        return "" if text is None else str(text)

    def redact_secrets_in_obj(value: Any, extra_secrets: Any = None) -> Any:
        return value

MIN_INTERVAL_SECONDS = 5
MAX_INTERVAL_SECONDS = 86400

_DURATION_TOKEN_RE = re.compile(
    r"(\d+(?:\.\d+)?)\s*(hours?|hrs?|hr|h|minutes?|mins?|min|m|seconds?|secs?|sec|s)(?![a-zA-Z])",
    re.IGNORECASE,
)
_CLOCK_TIME_RE = re.compile(r"^\s*(\d{1,2}):(\d{2})\s*$")
_BOX_COORDS_RE = re.compile(r"^\s*(\d+)\s*[,\s:x]\s*(\d+)\s*$")

_TK_CLIPBOARD_HELPER = r"""
import sys
import tkinter as tk

text = sys.stdin.read()
root = tk.Tk()
root.withdraw()
root.clipboard_clear()
root.clipboard_append(text)
root.update()
sys.stdout.write("READY\n")
sys.stdout.flush()
root.after(900, root.destroy)
root.mainloop()
"""


def parse_duration_seconds(
    raw: Any,
    *,
    min_seconds: int = MIN_INTERVAL_SECONDS,
    max_seconds: int = MAX_INTERVAL_SECONDS,
) -> int:
    """Parse an interval like 300, '5m', '1h30m', or '45s' into integer seconds."""
    if raw is None or raw == "":
        return 0
    if isinstance(raw, bool):
        raise ValueError("Duration cannot be a boolean.")
    if isinstance(raw, (int, float)):
        secs = int(round(float(raw)))
    else:
        s = str(raw).strip()
        if not s:
            return 0
        if re.fullmatch(r"\d+(?:\.\d+)?", s):
            secs = int(round(float(s)))
        else:
            matches = _DURATION_TOKEN_RE.findall(s)
            if not matches:
                raise ValueError(
                    f"Invalid duration '{raw}'. Use seconds (e.g. 300) or units like '30s', '5m', '1h30m'."
                )
            total = 0.0
            for num_str, unit in matches:
                val = float(num_str)
                u = unit.lower()
                if u.startswith("h"):
                    total += val * 3600.0
                elif u.startswith("m"):
                    total += val * 60.0
                else:
                    total += val
            secs = int(round(total))

    if secs <= 0:
        raise ValueError(f"Duration must be positive (got '{raw}').")
    if secs < min_seconds:
        raise ValueError(f"Duration must be at least {min_seconds}s to prevent accidental spam (got {secs}s).")
    if secs > max_seconds:
        raise ValueError(f"Duration must be at most {max_seconds}s (got {secs}s).")
    return secs


def parse_clock_times(raw: Any) -> list[str]:
    """Parse comma/space-separated or list HH:MM local 24h times into sorted ['HH:MM', ...]."""
    if raw is None or raw == "":
        return []
    tokens: list[str] = []
    if isinstance(raw, (list, tuple, set)):
        for item in raw:
            tokens.extend(re.split(r"[\s,;]+", str(item).strip()))
    else:
        tokens.extend(re.split(r"[\s,;]+", str(raw).strip()))

    normalized: set[str] = set()
    for tok in tokens:
        if not tok:
            continue
        m = _CLOCK_TIME_RE.match(tok)
        if not m:
            raise ValueError(f"Invalid clock time '{tok}'. Expected 24-hour HH:MM (e.g. 09:30 or 22:15).")
        hh, mm = int(m.group(1)), int(m.group(2))
        if not (0 <= hh <= 23 and 0 <= mm <= 59):
            raise ValueError(f"Clock time out of range: '{tok}'. Expected 00:00..23:59.")
        normalized.add(f"{hh:02d}:{mm:02d}")
    return sorted(normalized)


def parse_box_coords(raw: str) -> tuple[int, int]:
    """Parse normalized ROI box coordinates like '450,975' into (x, y) in 0..1000."""
    m = _BOX_COORDS_RE.match(str(raw or ""))
    if not m:
        raise ValueError(f"Invalid --tg-box '{raw}'. Expected 'X,Y' in 0..1000 (e.g. 450,975).")
    x = max(0, min(1000, int(m.group(1))))
    y = max(0, min(1000, int(m.group(2))))
    return x, y


def format_duration_brief(seconds: float) -> str:
    """Render seconds as a compact human string like '5m 00s' or '1h 15m'."""
    secs = max(0, int(round(seconds)))
    if secs < 60:
        return f"{secs}s"
    mins, rem_s = divmod(secs, 60)
    if mins < 60:
        return f"{mins}m {rem_s:02d}s" if rem_s else f"{mins}m"
    hrs, rem_m = divmod(mins, 60)
    if rem_m:
        return f"{hrs}h {rem_m}m"
    return f"{hrs}h"


def focus_telegram_window(window_title: str = "Telegram", timeout: float = 2.0) -> tuple[bool, str]:
    """Best-effort X11 window focus for Telegram Desktop via xdotool (strictly bounded timeout)."""
    xdotool = shutil.which("xdotool")
    if not xdotool:
        return False, "xdotool not installed; relying on direct ROI click."

    searches: list[tuple[str, str]] = [
        ("--class", "TelegramDesktop"),
        ("--class", "telegram-desktop"),
        ("--class", "Telegram"),
    ]
    cleaned_title = (window_title or "").strip()
    if cleaned_title:
        searches.append(("--name", cleaned_title))
    if cleaned_title.lower() != "telegram":
        searches.append(("--name", "Telegram"))

    seen_queries: set[tuple[str, str]] = set()
    matched_wid = ""
    matched_desc = ""
    for flag, query in searches:
        key = (flag, query.lower())
        if key in seen_queries:
            continue
        seen_queries.add(key)
        try:
            res = subprocess.run(
                [xdotool, "search", "--onlyvisible", flag, query],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                wids = [line.strip() for line in res.stdout.splitlines() if line.strip()]
                if wids:
                    matched_wid = wids[0]
                    matched_desc = f"{flag}={query}"
                    break
        except (OSError, subprocess.SubprocessError):
            continue

    if not matched_wid:
        return False, f"No visible Telegram window matched (title hint: '{cleaned_title or 'Telegram'}')."

    try:
        act = subprocess.run(
            [xdotool, "windowactivate", "--sync", matched_wid],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if act.returncode == 0:
            time.sleep(0.12)
            return True, f"Focused Telegram window {matched_wid} ({matched_desc})."
    except subprocess.TimeoutExpired:
        try:
            subprocess.run(
                [xdotool, "windowactivate", matched_wid],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            time.sleep(0.12)
            return True, f"Activated Telegram window {matched_wid} ({matched_desc})."
        except (OSError, subprocess.SubprocessError):
            pass
    except (OSError, subprocess.SubprocessError):
        pass

    return False, f"Found Telegram window {matched_wid} but failed to activate it."


def keep_session_awake() -> None:
    """Best-effort X11 screensaver reset so the display stays awake while the user is away."""
    xset = shutil.which("xset")
    if not xset:
        return
    try:
        subprocess.run(
            [xset, "s", "reset"],
            capture_output=True,
            timeout=1.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _paste_via_xclip_or_xsel(text: str, pyautogui_mod: Any) -> Optional[str]:
    for tool_name, cmd in (
        ("xclip", ["xclip", "-selection", "clipboard"]),
        ("xsel", ["xsel", "--clipboard", "--input"]),
    ):
        exe = shutil.which(tool_name)
        if not exe:
            continue
        try:
            res = subprocess.run(
                [exe, *cmd[1:]],
                input=text,
                text=True,
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            if res.returncode == 0:
                time.sleep(0.08)
                pyautogui_mod.hotkey("ctrl", "v")
                time.sleep(0.08)
                return tool_name
        except (OSError, subprocess.SubprocessError):
            continue
    return None


def _paste_via_tk_helper(text: str, pyautogui_mod: Any) -> Optional[str]:
    """Host text on the X11 clipboard via a brief Tk subprocess while pressing Ctrl+V."""
    if not os.environ.get("DISPLAY"):
        return None
    proc: Optional[subprocess.Popen[str]] = None
    try:
        proc = subprocess.Popen(
            [sys.executable, "-c", _TK_CLIPBOARD_HELPER],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(text)
        proc.stdin.close()

        # Wait briefly for Tk to signal clipboard ownership before sending Ctrl+V
        deadline = time.monotonic() + 1.5
        ready = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            line = proc.stdout.readline()
            if line.strip() == "READY":
                ready = True
                break
        if not ready:
            return None

        time.sleep(0.06)
        pyautogui_mod.hotkey("ctrl", "v")
        time.sleep(0.18)
        return "clipboard-tk"
    except (OSError, subprocess.SubprocessError):
        return None
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.wait(timeout=1.2)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    proc.kill()


def _type_via_xdotool(text: str, pyautogui_mod: Any) -> Optional[str]:
    xdotool = shutil.which("xdotool")
    if not xdotool or not os.environ.get("DISPLAY"):
        return None
    lines = text.splitlines() if text else [""]
    try:
        for idx, line in enumerate(lines):
            if line:
                res = subprocess.run(
                    [xdotool, "type", "--clearmodifiers", "--delay", "12", "--", line],
                    capture_output=True,
                    text=True,
                    timeout=max(5.0, len(line) * 0.05),
                    check=False,
                )
                if res.returncode != 0:
                    return None
            if idx < len(lines) - 1:
                pyautogui_mod.hotkey("shift", "enter")
                time.sleep(0.04)
        return "xdotool"
    except (OSError, subprocess.SubprocessError):
        return None


def enter_telegram_text(text: str, pyautogui_mod: Any, press_enter: bool = True) -> str:
    """
    Insert exact verbatim UTF-8 / emoji / multiline text into the focused Telegram input box.
    Prefers clipboard paste (preserves Unicode & newlines cleanly), then falls back to
    xdotool typing and finally pyautogui.write with Shift+Enter for line breaks.
    """
    if not text:
        raise ValueError("Cannot post an empty Telegram message.")

    method = (
        _paste_via_xclip_or_xsel(text, pyautogui_mod)
        or _paste_via_tk_helper(text, pyautogui_mod)
        or _type_via_xdotool(text, pyautogui_mod)
    )
    if method is None:
        lines = text.splitlines() if text else [""]
        for idx, line in enumerate(lines):
            if line:
                pyautogui_mod.write(line, interval=0.015)
            if idx < len(lines) - 1:
                pyautogui_mod.hotkey("shift", "enter")
                time.sleep(0.04)
        method = "pyautogui"

    if press_enter:
        time.sleep(0.10)
        pyautogui_mod.press("enter")
    return method


@dataclass
class TelegramAdminSession:
    """Tracks the Telegram channel admin repeating-post schedule & visual awareness state."""

    active: bool = False
    message: str = ""
    message_locked: bool = False
    input_x: Optional[int] = None
    input_y: Optional[int] = None
    interval_seconds: int = 0
    clock_times: list[str] = field(default_factory=list)
    window_title: str = "Telegram"
    post_immediately: bool = True
    immediate_posted: bool = False
    posts_sent: int = 0
    last_post_epoch: Optional[float] = None
    last_post_monotonic: Optional[float] = None
    last_post_wall: str = ""
    next_interval_monotonic: Optional[float] = None
    fired_clock_slots: set[str] = field(default_factory=set)
    created_at: str = ""

    def reset(self) -> None:
        self.active = False
        self.message = ""
        self.message_locked = False
        self.input_x = None
        self.input_y = None
        self.interval_seconds = 0
        self.clock_times = []
        self.window_title = "Telegram"
        self.post_immediately = True
        self.immediate_posted = False
        self.posts_sent = 0
        self.last_post_epoch = None
        self.last_post_monotonic = None
        self.last_post_wall = ""
        self.next_interval_monotonic = None
        self.fired_clock_slots.clear()
        self.created_at = ""

    def has_input_box(self) -> bool:
        return self.input_x is not None and self.input_y is not None

    def set_input_box(self, x: int, y: int) -> str:
        self.input_x = max(0, min(1000, int(x)))
        self.input_y = max(0, min(1000, int(y)))
        return f"Telegram input box set to normalized ({self.input_x}, {self.input_y})."

    def configure(
        self,
        *,
        message: str = "",
        input_x: Optional[int] = None,
        input_y: Optional[int] = None,
        interval: Any = 0,
        clock_times: Any = "",
        post_immediately: Optional[bool] = None,
        window_title: str = "Telegram",
        lock_message: bool = False,
        now_mono: Optional[float] = None,
    ) -> str:
        """Configure or update the Telegram channel repeating schedule."""
        now_m = time.monotonic() if now_mono is None else float(now_mono)

        # Preserve operator-locked verbatim message if already set via CLI
        incoming_msg = str(message or "")
        preserved_locked = False
        if self.message_locked and self.message:
            effective_msg = self.message
            if incoming_msg and incoming_msg != self.message:
                preserved_locked = True
        else:
            effective_msg = incoming_msg if incoming_msg else self.message

        if not effective_msg.strip():
            raise ValueError("A non-empty message is required for the Telegram channel schedule.")

        parsed_interval = parse_duration_seconds(interval) if interval not in (None, "", 0, "0") else self.interval_seconds
        parsed_clocks = parse_clock_times(clock_times) if clock_times not in (None, "", []) else list(self.clock_times)

        if parsed_interval <= 0 and not parsed_clocks:
            raise ValueError(
                "Provide at least one schedule trigger: interval_seconds (e.g. 300) and/or clock_times (e.g. '22:00,22:30')."
            )

        if input_x is not None and int(input_x) >= 0:
            self.input_x = max(0, min(1000, int(input_x)))
        if input_y is not None and int(input_y) >= 0:
            self.input_y = max(0, min(1000, int(input_y)))

        self.message = effective_msg
        if lock_message:
            self.message_locked = True
        self.interval_seconds = parsed_interval
        self.clock_times = parsed_clocks
        if window_title and window_title.strip():
            self.window_title = window_title.strip()

        # Smart default: post immediately when using an interval, wait for clock slot if clock-only
        if post_immediately is None:
            self.post_immediately = parsed_interval > 0
        else:
            self.post_immediately = bool(post_immediately)

        if not self.active:
            self.created_at = time.strftime("%Y-%m-%d %H:%M:%S")
        self.active = True

        if self.interval_seconds > 0 and self.next_interval_monotonic is None:
            self.next_interval_monotonic = now_m + self.interval_seconds

        parts = [
            f"Telegram admin schedule ACTIVE (message={len(self.message)} chars",
            f"locked={self.message_locked}",
        ]
        if self.has_input_box():
            parts.append(f"box=({self.input_x},{self.input_y})")
        else:
            parts.append("box=UNSET (locate Telegram message input box first)")
        if self.interval_seconds > 0:
            parts.append(f"interval=every {format_duration_brief(self.interval_seconds)}")
        if self.clock_times:
            parts.append(f"clock_times={','.join(self.clock_times)}")
        parts.append(f"post_immediately={self.post_immediately})")
        note = " [Preserved verbatim operator CLI message.]" if preserved_locked else ""
        return " | ".join(parts) + note

    def due_reason(
        self,
        now_mono: Optional[float] = None,
        now_struct: Optional[time.struct_time] = None,
    ) -> Optional[tuple[str, str]]:
        """Return (kind, label) if a scheduled post should fire right now, else None."""
        if not self.active or not self.message or not self.has_input_box():
            return None

        now_m = time.monotonic() if now_mono is None else float(now_mono)
        now_st = time.localtime() if now_struct is None else now_struct

        if self.post_immediately and not self.immediate_posted:
            return ("immediate", "initial post")

        if self.clock_times:
            hhmm = time.strftime("%H:%M", now_st)
            slot_key = time.strftime("%Y-%m-%d %H:%M", now_st)
            if hhmm in self.clock_times and slot_key not in self.fired_clock_slots:
                return ("clock", slot_key)

        if self.interval_seconds > 0:
            if self.next_interval_monotonic is None or now_m >= self.next_interval_monotonic:
                return ("interval", f"every {format_duration_brief(self.interval_seconds)}")

        return None

    def mark_posted(
        self,
        kind: str,
        label: str,
        *,
        now_mono: Optional[float] = None,
        now_epoch: Optional[float] = None,
        now_struct: Optional[time.struct_time] = None,
    ) -> None:
        now_m = time.monotonic() if now_mono is None else float(now_mono)
        now_e = time.time() if now_epoch is None else float(now_epoch)
        now_st = time.localtime(now_e) if now_struct is None else now_struct

        self.posts_sent += 1
        self.last_post_epoch = now_e
        self.last_post_monotonic = now_m
        self.last_post_wall = time.strftime("%H:%M:%S", now_st)
        self.immediate_posted = True

        if kind == "clock":
            self.fired_clock_slots.add(label)
            today_prefix = time.strftime("%Y-%m-%d ", now_st)
            if len(self.fired_clock_slots) > 64:
                self.fired_clock_slots = {s for s in self.fired_clock_slots if s.startswith(today_prefix)}
        elif kind in ("immediate", "interval") and self.interval_seconds > 0:
            self.next_interval_monotonic = now_m + self.interval_seconds

        # If manual post fired during an interval schedule, keep interval anchored cleanly if unset
        if self.interval_seconds > 0 and self.next_interval_monotonic is None:
            self.next_interval_monotonic = now_m + self.interval_seconds

    def seconds_until_next(
        self,
        now_mono: Optional[float] = None,
        now_struct: Optional[time.struct_time] = None,
    ) -> Optional[float]:
        """Compute seconds until the earliest upcoming scheduled trigger."""
        if not self.active:
            return None
        if self.post_immediately and not self.immediate_posted and self.has_input_box():
            return 0.0

        now_m = time.monotonic() if now_mono is None else float(now_mono)
        now_st = time.localtime() if now_struct is None else now_struct

        candidates: list[float] = []
        if self.interval_seconds > 0:
            if self.next_interval_monotonic is None:
                candidates.append(0.0)
            else:
                candidates.append(max(0.0, self.next_interval_monotonic - now_m))

        if self.clock_times:
            now_sec = now_st.tm_hour * 3600 + now_st.tm_min * 60 + now_st.tm_sec
            today_str = time.strftime("%Y-%m-%d", now_st)
            current_hhmm = time.strftime("%H:%M", now_st)
            for hhmm in self.clock_times:
                hh_s, mm_s = hhmm.split(":")
                target_sec = int(hh_s) * 3600 + int(mm_s) * 60
                slot_key = f"{today_str} {hhmm}"
                if hhmm == current_hhmm and slot_key not in self.fired_clock_slots:
                    candidates.append(0.0)
                elif target_sec > now_sec:
                    candidates.append(float(target_sec - now_sec))
                else:
                    candidates.append(float(86400 - now_sec + target_sec))

        return min(candidates) if candidates else None

    def next_due_description(
        self,
        now_mono: Optional[float] = None,
        now_struct: Optional[time.struct_time] = None,
    ) -> str:
        secs = self.seconds_until_next(now_mono=now_mono, now_struct=now_struct)
        if secs is None:
            return "not scheduled"
        if secs <= 0.5:
            return "due now"
        return f"in {format_duration_brief(secs)}"

    def status_summary(
        self,
        now_mono: Optional[float] = None,
        now_struct: Optional[time.struct_time] = None,
    ) -> str:
        if not self.active:
            return "Telegram admin schedule is INACTIVE."
        preview = self.message.replace("\n", " / ")
        if len(preview) > 70:
            preview = preview[:67] + "..."
        sched_bits: list[str] = []
        if self.interval_seconds > 0:
            sched_bits.append(f"every {format_duration_brief(self.interval_seconds)}")
        if self.clock_times:
            sched_bits.append(f"at {','.join(self.clock_times)}")
        box_str = f"({self.input_x},{self.input_y})" if self.has_input_box() else "UNSET"
        last_str = self.last_post_wall or "never"
        next_str = self.next_due_description(now_mono=now_mono, now_struct=now_struct)
        return (
            f"ACTIVE | posts_sent={self.posts_sent} | last={last_str} | next={next_str} | "
            f"schedule={' + '.join(sched_bits)} | box={box_str} | msg='{preview}'"
        )

    def stop(self, reason: str = "") -> str:
        count = self.posts_sent
        self.active = False
        suffix = f" ({reason})" if reason else ""
        return f"Telegram admin schedule STOPPED after {count} post(s){suffix}."


def safe_read_text_file(path: str, max_bytes: int = 65536) -> str:
    """
    Reads a UTF-8 text file safely without following symlinks and enforcing a max byte cap.
    Used for operator message files or persisted state reads.
    """
    expanded = os.path.expanduser(str(path or ""))
    if not expanded or "\x00" in expanded:
        raise ValueError("Invalid file path.")
    if os.path.islink(expanded):
        raise OSError(f"Refusing to read symlinked file: {expanded}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(expanded, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing to read non-regular file: {expanded}")
        if st.st_size > max_bytes:
            raise ValueError(f"File exceeds maximum allowed size ({st.st_size} > {max_bytes} bytes).")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(8192, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"File exceeds maximum allowed size ({max_bytes} bytes).")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def safe_read_json_state(path: str, default: Optional[dict[str, Any]] = None, max_bytes: int = 262144) -> dict[str, Any]:
    """Loads JSON state from `path` safely, rejecting symlinks and oversized files."""
    fallback = dict(default) if isinstance(default, dict) else {}
    expanded = os.path.expanduser(str(path or ""))
    if not expanded or not os.path.lexists(expanded):
        return fallback
    if os.path.islink(expanded):
        return fallback
    try:
        raw = safe_read_text_file(expanded, max_bytes=max_bytes)
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else fallback
    except Exception:
        return fallback


def log_telegram_audit(
    audit_path: str,
    event_type: str,
    *,
    trigger: str = "",
    model_or_backend: str = "telegram-admin-tool",
    policy_decision: str = "allow",
    state_change: str = "",
    rollback_or_recovery: str = "none",
    details: Optional[dict[str, Any]] = None,
) -> None:
    """Appends a secret-redacted structured JSONL audit record without following symlinks."""
    expanded = os.path.expanduser(str(audit_path or ""))
    if not expanded or os.path.islink(expanded):
        return
    try:
        parent = os.path.dirname(os.path.abspath(expanded))
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        entry = {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event_type": str(event_type),
            "trigger": redact_secrets(str(trigger))[:240],
            "model_or_backend": str(model_or_backend),
            "policy_decision": str(policy_decision),
            "state_change": redact_secrets(str(state_change))[:300],
            "rollback_or_recovery": str(rollback_or_recovery),
            "details": redact_secrets_in_obj(details or {}),
        }
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(expanded, flags, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, default=str) + "\n")
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
    except OSError:
        pass


def run_watch_cycle(
    session: TelegramAdminSession,
    *,
    grab_roi_fn: Callable[[], Any],
    mean_diff_fn: Callable[[Any, Any], float],
    post_due_fn: Callable[[str, str], str],
    max_wait: int = 120,
    check_interval: int = 3,
    change_threshold: float = 2.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    localtime_fn: Callable[[], time.struct_time] = time.localtime,
    keep_awake_fn: Callable[[], None] = keep_session_awake,
    max_consecutive_failures: int = 5,
) -> str:
    """
    Stay continuously aware of the Telegram channel ROI for up to `max_wait` seconds:
    - Immediately executes any due scheduled post deterministically via `post_due_fn`.
    - Polls the ROI every `check_interval` seconds and wakes early if visible channel
      activity exceeds `change_threshold`.
    - Keeps the desktop session awake while the operator is away.
    - Guards `grab_roi_fn`, `mean_diff_fn`, and `post_due_fn` with a consecutive-failure
      circuit breaker so transient GUI/clipboard errors never crash the watch loop.
    """
    wait_cap = max(5, min(300, int(max_wait)))
    poll_s = max(1, min(15, int(check_interval)))
    threshold = max(0.5, min(25.0, float(change_threshold)))
    failure_limit = max(1, int(max_consecutive_failures))
    consecutive_failures = 0

    # 1. Immediate check before waiting so due posts never slip
    due = session.due_reason(now_mono=monotonic_fn(), now_struct=localtime_fn())
    if due is not None:
        kind, label = due
        try:
            post_result = post_due_fn(kind, label)
            next_desc = session.next_due_description(now_mono=monotonic_fn(), now_struct=localtime_fn())
            return (
                f"POSTED_SCHEDULED ({kind}: {label}): {post_result} "
                f"Total posts={session.posts_sent}. Next post {next_desc}. "
                "Verify the screenshot and continue calling telegram_watch_and_wait."
            )
        except Exception as exc:
            err_msg = redact_secrets(f"{type(exc).__name__}: {exc}")[:240]
            return (
                f"WATCH_ERROR (post_due_fn failed for {kind}: {label}): {err_msg}. "
                "Check Telegram window focus/ROI and retry telegram_watch_and_wait."
            )

    baseline: Any = None
    try:
        baseline = grab_roi_fn()
    except Exception as exc:
        consecutive_failures += 1
        if consecutive_failures >= failure_limit:
            err_msg = redact_secrets(f"{type(exc).__name__}: {exc}")[:240]
            return (
                f"WATCH_CIRCUIT_OPEN: Aborted watch cycle after {consecutive_failures} consecutive "
                f"ROI capture failure(s): {err_msg}"
            )

    start_m = monotonic_fn()
    last_check_m = start_m
    last_awake_m = start_m

    while True:
        now_m = monotonic_fn()
        elapsed = now_m - start_m

        # Check due schedule on every sub-second tick for crisp timing
        due = session.due_reason(now_mono=now_m, now_struct=localtime_fn())
        if due is not None:
            kind, label = due
            try:
                post_result = post_due_fn(kind, label)
                consecutive_failures = 0
                next_desc = session.next_due_description(now_mono=monotonic_fn(), now_struct=localtime_fn())
                return (
                    f"POSTED_SCHEDULED ({kind}: {label}): {post_result} "
                    f"Total posts={session.posts_sent}. Next post {next_desc}. "
                    "Verify the screenshot and continue calling telegram_watch_and_wait."
                )
            except Exception as exc:
                consecutive_failures += 1
                err_msg = redact_secrets(f"{type(exc).__name__}: {exc}")[:240]
                if consecutive_failures >= failure_limit:
                    return (
                        f"WATCH_CIRCUIT_OPEN: Aborted watch cycle after {consecutive_failures} consecutive "
                        f"post/capture failure(s) ({kind}: {label}): {err_msg}"
                    )
                sleep_fn(min(float(poll_s), max(0.25, wait_cap - elapsed)))
                continue

        if elapsed >= wait_cap:
            next_desc = session.next_due_description(now_mono=now_m, now_struct=localtime_fn())
            now_wall = time.strftime("%H:%M:%S", localtime_fn())
            return (
                f"WATCH_HEARTBEAT: Quiet for {int(round(elapsed))}s (local time {now_wall}, "
                f"posts_sent={session.posts_sent}, next post {next_desc}). "
                "Call telegram_watch_and_wait to keep watching."
            )

        # Keep display/screensaver awake every ~30s
        if now_m - last_awake_m >= 30.0:
            try:
                keep_awake_fn()
            except Exception:
                pass
            last_awake_m = now_m

        # Periodic visual awareness poll
        if now_m - last_check_m >= poll_s:
            last_check_m = now_m
            try:
                current = grab_roi_fn()
                if baseline is None:
                    baseline = current
                    consecutive_failures = 0
                else:
                    delta = mean_diff_fn(baseline, current)
                    consecutive_failures = 0
                    if delta >= threshold:
                        next_desc = session.next_due_description(now_mono=now_m, now_struct=localtime_fn())
                        now_wall = time.strftime("%H:%M:%S", localtime_fn())
                        return (
                            f"ACTIVITY_DETECTED: Screen changed (delta={delta:.2f} >= {threshold:.1f}) "
                            f"after {int(round(elapsed))}s at {now_wall} (posts_sent={session.posts_sent}, "
                            f"next post {next_desc}). Inspect the updated screenshot to stay aware, "
                            "then resume telegram_watch_and_wait."
                        )
            except Exception as exc:
                consecutive_failures += 1
                if consecutive_failures >= failure_limit:
                    err_msg = redact_secrets(f"{type(exc).__name__}: {exc}")[:240]
                    return (
                        f"WATCH_CIRCUIT_OPEN: Aborted watch cycle after {consecutive_failures} consecutive "
                        f"ROI capture/diff failure(s): {err_msg}"
                    )

        remaining = wait_cap - elapsed
        sleep_fn(min(0.5, max(0.05, remaining)))

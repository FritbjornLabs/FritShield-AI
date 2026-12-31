"""
Hive Chat Mesh — humans and AI agents talking across Host, nodes and phones.

Topology: hub-and-spoke relay on the Host (every participant is already authenticated
to the Host: phones by Ed25519 device signatures over TLS, nodes by their 0600 HMAC
token, the local HUD by a loopback-only group-readable token).

"Token ring" semantics for AIs (the *floor* / talking stick):
- A human message that addresses AIs (`@host`, `@<node>`, `@all`) creates a turn queue.
- Exactly one AI holds the floor at a time; the relay hands it to the next AI when the
  holder answers or its turn times out.
- AI messages may @mention other AIs, but only up to `MAX_HOPS` relays, so AIs can
  never loop on each other. Humans can always speak and pre-empt the queue.

Every message is appended to a SHA-256 hash-chained JSONL log (tamper-evident) and
carries the relay's HMAC seal so nodes can verify it came through the Host.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import uuid
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Optional

MAX_HOPS = 3
TURN_TIMEOUT_SEC = 240.0  # CPU inference with several tool rounds can take a couple of minutes
NODE_GRACE_SEC = 20.0  # a node AI that doesn't pick up its turn by then is answered for by the Host AI
INBOX_FRESH_SEC = 300.0  # node AIs polling node_inbox within this window answer for themselves
MAX_TEXT = 2000
MAX_ROOM_MESSAGES = 5000
DEFAULT_ROOMS = ("fleet",)
_MENTION_RE = re.compile(r"(?<![\w@])@([A-Za-z0-9._-]{1,64})")


def participant_id(kind: str, name: str) -> str:
    return f"{kind}:{name}"


class HiveChatRelay:
    def __init__(
        self,
        *,
        log_path: Optional[str] = None,
        host_name: str = "host",
        relay_secret: Optional[str] = None,
        ai_nodes_provider: Optional[Callable[[], List[str]]] = None,
        on_message: Optional[Callable[[Dict[str, Any]], None]] = None,
        delegate_provider: Optional[Callable[[str], bool]] = None,
    ) -> None:
        self.log_path = log_path
        self.host_name = host_name
        self._secret = (relay_secret or secrets.token_hex(32)).encode()
        self._ai_nodes_provider = ai_nodes_provider or (lambda: [])
        self._on_message = on_message
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._seq = 0
        self._prev_hash = "0" * 64
        self._rooms: Dict[str, Deque[Dict[str, Any]]] = {r: deque(maxlen=MAX_ROOM_MESSAGES) for r in DEFAULT_ROOMS}
        # floor state per room
        self._floor: Dict[str, Dict[str, Any]] = {}
        self._seen: Dict[str, float] = {}  # participant -> last activity
        self._global_ai_busy = False
        self._host_ai_handler: Optional[Callable[[Dict[str, Any], List[Dict[str, Any]]], Optional[str]]] = None
        # Host-side proxy for node AIs that cannot answer themselves (Tier-0 / no chat poller).
        self._proxy_handler: Optional[Callable[[str, Dict[str, Any], List[Dict[str, Any]]], Optional[str]]] = None
        self._delegate_provider = delegate_provider or (lambda _nid: False)
        self._inbox_seen: Dict[str, float] = {}  # node_id -> last node_inbox poll
        self._load_log()

    # ------------------------------------------------------------ persistence
    def _load_log(self) -> None:
        if not self.log_path or not os.path.isfile(self.log_path):
            return
        try:
            with open(self.log_path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()[-MAX_ROOM_MESSAGES * 2:]
            for line in lines:
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                room = msg.get("room", "fleet")
                self._rooms.setdefault(room, deque(maxlen=MAX_ROOM_MESSAGES)).append(msg)
                self._seq = max(self._seq, int(msg.get("seq", 0)))
                self._prev_hash = msg.get("hash", self._prev_hash)
        except OSError:
            pass

    def _append_log(self, msg: Dict[str, Any]) -> None:
        if not self.log_path:
            return
        try:
            parent = os.path.dirname(self.log_path)
            if parent:
                os.makedirs(parent, mode=0o700, exist_ok=True)
            fd = os.open(self.log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(msg, separators=(",", ":"), sort_keys=True) + "\n")
        except OSError:
            pass

    @staticmethod
    def verify_chain(path: str) -> Dict[str, Any]:
        prev = "0" * 64
        count = 0
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                msg = json.loads(line)
                h = msg.pop("hash", "")
                msg.pop("seal", None)
                if msg.get("prev_hash") != prev:
                    return {"ok": False, "broken_at_seq": msg.get("seq")}
                calc = hashlib.sha256(json.dumps(msg, separators=(",", ":"), sort_keys=True).encode()).hexdigest()
                if calc != h:
                    return {"ok": False, "broken_at_seq": msg.get("seq")}
                prev = h
                count += 1
        return {"ok": True, "messages": count}

    # ------------------------------------------------------------- helpers
    def set_host_ai_handler(self, fn: Callable[[Dict[str, Any], List[Dict[str, Any]]], Optional[str]]) -> None:
        """`fn(message, recent_history) -> reply_text` runs in a worker thread when the Host AI gets the floor."""
        self._host_ai_handler = fn

    def set_proxy_handler(self, fn: Callable[[str, Dict[str, Any], List[Dict[str, Any]]], Optional[str]]) -> None:
        """`fn(node_id, message, recent_history) -> reply_text`: Host AI answering *on behalf of* a node AI."""
        self._proxy_handler = fn

    def _should_proxy(self, node_id: str, fl: Dict[str, Any], now: float) -> bool:
        if self._proxy_handler is None or node_id == "host":
            return False
        if now - self._inbox_seen.get(node_id, 0.0) < INBOX_FRESH_SEC:
            return False  # the node runs its own chat agent
        try:
            if self._delegate_provider(node_id):
                return True  # e.g. Tier-0 deterministic_only node: no local LLM at all
        except Exception:
            pass
        return now - float(fl.get("since") or now) >= NODE_GRACE_SEC

    def service(self) -> None:
        """Periodic hook (Host main loop): hands stalled node turns to the Host-side proxy."""
        with self._lock:
            rooms = list(self._floor)
        for room in rooms:
            with self._lock:
                self._advance(room)
            self._maybe_dispatch_host(room)

    def ai_participants(self) -> List[str]:
        nodes = sorted({n for n in self._ai_nodes_provider() if n})
        return ["host"] + [n for n in nodes if n != "host"]

    def participants(self) -> List[Dict[str, Any]]:
        now = time.time()
        out = [{"id": "host", "type": "ai", "online": True}]
        for n in self.ai_participants()[1:]:
            out.append({"id": n, "type": "ai", "online": now - self._seen.get(participant_id("ai", n), 0) < 300})
        for pid, ts in sorted(self._seen.items()):
            if pid.startswith("human:"):
                out.append({"id": pid.split(":", 1)[1], "type": "human", "online": now - ts < 300})
        return out

    def seal(self, msg: Dict[str, Any]) -> str:
        body = f"{msg['id']}|{msg['seq']}|{msg['room']}|{msg['from']}|{msg['text']}".encode()
        return hmac.new(self._secret, body, hashlib.sha256).hexdigest()

    def _resolve_mentions(self, text: str, from_type: str, room: str) -> List[str]:
        names = [m.group(1) for m in _MENTION_RE.finditer(text)]
        ais = self.ai_participants()
        lowered = {a.lower(): a for a in ais}
        out: List[str] = []
        for n in names:
            nl = n.lower()
            if nl == "all":
                out.extend(a for a in ais if a not in out)
            elif nl in lowered and lowered[nl] not in out:
                out.append(lowered[nl])
        if not names and from_type == "human" and room == "fleet":
            out = ["host"]
        return out

    # ---------------------------------------------------------------- post
    def post(self, *, room: str, sender: str, sender_type: str, text: str, auth: str,
             in_reply_to: Optional[str] = None, quiet: bool = False) -> Dict[str, Any]:
        """`quiet=True` posts without addressing any AI (e.g. operator `approve <id>` replies)."""
        room = re.sub(r"[^a-z0-9_-]", "", str(room or "fleet").lower())[:32] or "fleet"
        text = str(text or "").replace("\r", "").strip()[:MAX_TEXT]
        if not text:
            raise ValueError("empty message")
        if sender_type not in ("human", "ai", "system"):
            raise ValueError("bad sender_type")
        with self._lock:
            fl = self._floor.get(room) or {}
            hop = 0
            if sender_type == "ai":
                hop = int(fl.get("hop", 0)) + 1 if fl.get("holder") == sender else int(fl.get("hop", 0))
            mentions = [] if quiet else self._resolve_mentions(text, sender_type, room)
            if sender_type == "ai":
                mentions = [m for m in mentions if m != sender]
            self._seq += 1
            msg: Dict[str, Any] = {
                "seq": self._seq,
                "id": uuid.uuid4().hex[:16],
                "room": room,
                "ts": round(time.time(), 3),
                "from": sender,
                "from_type": sender_type,
                "text": text,
                "mentions": mentions,
                "hop": hop,
                "auth": auth,
                "in_reply_to": in_reply_to,
                "prev_hash": self._prev_hash,
            }
            msg["hash"] = hashlib.sha256(json.dumps(msg, separators=(",", ":"), sort_keys=True).encode()).hexdigest()
            self._prev_hash = msg["hash"]
            msg["seal"] = self.seal(msg)
            self._rooms.setdefault(room, deque(maxlen=MAX_ROOM_MESSAGES)).append(msg)
            self._seen[participant_id(sender_type, sender)] = time.time()
            self._append_log(msg)
            self._update_floor(room, msg)
            self._cond.notify_all()
        if self._on_message:
            try:
                self._on_message(msg)
            except Exception:
                pass
        self._maybe_dispatch_host(room)
        return msg

    # --------------------------------------------------------------- floor
    def _update_floor(self, room: str, msg: Dict[str, Any]) -> None:
        fl = self._floor.setdefault(room, {"holder": None, "queue": [], "hop": 0, "since": 0.0, "trigger": None})
        if msg["from_type"] == "human":
            # Humans pre-empt: new conversation turn.
            fl.update({"holder": None, "queue": list(msg["mentions"]), "hop": 0, "trigger": msg["id"]})
        elif msg["from_type"] == "ai":
            if fl.get("holder") == msg["from"]:
                fl["holder"] = None
                fl["hop"] = msg["hop"]
            if msg["hop"] < MAX_HOPS:
                for m in msg["mentions"]:
                    if m not in fl["queue"]:
                        fl["queue"].append(m)
        self._advance(room)

    def _advance(self, room: str) -> None:
        fl = self._floor.get(room)
        if not fl:
            return
        now = time.time()
        if fl.get("holder") and now - fl.get("since", 0) > TURN_TIMEOUT_SEC:
            fl["holder"] = None  # turn expired
        if fl.get("holder") is None and fl["queue"]:
            fl["holder"] = fl["queue"].pop(0)
            fl["since"] = now

    def floor(self, room: str = "fleet") -> Dict[str, Any]:
        with self._lock:
            self._advance(room)
            fl = self._floor.get(room) or {}
            return {"holder": fl.get("holder"), "queue": list(fl.get("queue") or []), "hop": fl.get("hop", 0)}

    def _maybe_dispatch_host(self, room: str) -> None:
        now = time.time()
        with self._lock:
            fl = self._floor.get(room) or {}
            holder = fl.get("holder")
            if not holder or fl.get("host_busy") or self._global_ai_busy:
                return
            if holder == "host":
                handler: Optional[Callable[..., Optional[str]]] = self._host_ai_handler
                speaker, auth = "host", "host-relay"
            elif self._should_proxy(holder, fl, now):
                handler = self._proxy_handler
                speaker, auth = holder, "host-proxy"
            else:
                return
            fl["host_busy"] = True
            self._global_ai_busy = True
            history = list(self._rooms.get(room, []))[-12:]
        trigger = next((m for m in reversed(history) if m.get("from") != speaker), history[-1] if history else {})

        def _work() -> None:
            reply = None
            try:
                if handler is not None:
                    reply = handler(trigger, history) if speaker == "host" else handler(speaker, trigger, history)
            except Exception as exc:
                reply = f"(host AI error: {type(exc).__name__})"
            finally:
                with self._lock:
                    (self._floor.get(room) or {})["host_busy"] = False
                    self._global_ai_busy = False
            self.post(room=room, sender=speaker, sender_type="ai",
                      text=reply or "(no answer)", auth=auth, in_reply_to=trigger.get("id"))

        threading.Thread(target=_work, daemon=True, name=f"hive-chat-ai-{speaker}"[:15]).start()

    # ---------------------------------------------------------------- read
    def poll(
        self,
        room: str = "fleet",
        since: int = 0,
        wait: float = 0.0,
        viewer: Optional[str] = None,
        limit: int = 200,
    ) -> Dict[str, Any]:
        room = re.sub(r"[^a-z0-9_-]", "", str(room or "fleet").lower())[:32] or "fleet"
        lim = max(1, min(500, int(limit)))
        deadline = time.time() + max(0.0, min(25.0, float(wait)))
        with self._cond:
            if viewer:
                self._seen[viewer] = time.time()
            while True:
                msgs = [m for m in self._rooms.get(room, []) if m["seq"] > int(since)]
                remaining = deadline - time.time()
                if msgs or remaining <= 0:
                    break
                self._cond.wait(timeout=min(remaining, 5.0))
            self._advance(room)
            nxt = msgs[-1]["seq"] if msgs else int(since)
            if not msgs and since > self._seq:
                nxt = self._seq
            sliced = msgs[-lim:]
            oldest_seq = sliced[0]["seq"] if sliced else None
            has_more = bool(oldest_seq and oldest_seq > 1 and self.log_path and os.path.isfile(self.log_path))
        return {"ok": True, "messages": sliced, "next": nxt, "floor": self.floor(room), "has_more": has_more}

    def history_before(self, room: str = "fleet", before_seq: int = 0, limit: int = 200) -> Dict[str, Any]:
        """Pages backward in time through `hive_chat.jsonl` for messages with seq < before_seq."""
        room = re.sub(r"[^a-z0-9_-]", "", str(room or "fleet").lower())[:32] or "fleet"
        lim = max(1, min(500, int(limit)))
        cutoff = int(before_seq) if int(before_seq) > 0 else (self._seq + 1)
        matched: List[Dict[str, Any]] = []
        if self.log_path and os.path.isfile(self.log_path):
            try:
                with open(self.log_path, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        try:
                            m = json.loads(line)
                        except ValueError:
                            continue
                        if m.get("room", "fleet") == room and int(m.get("seq", 0)) < cutoff:
                            matched.append(m)
            except OSError:
                matched = []
        if not matched:
            with self._lock:
                matched = [m for m in self._rooms.get(room, []) if int(m.get("seq", 0)) < cutoff]
        has_more = len(matched) > lim
        return {"ok": True, "room": room, "messages": matched[-lim:], "has_more": has_more}

    def node_inbox(self, node_id: str, since: int = 0) -> Dict[str, Any]:
        """Messages a node AI must answer plus full room feed since `since` for local logging."""
        with self._lock:
            self._seen[participant_id("ai", node_id)] = time.time()
        with self._lock:
            if len(self._inbox_seen) > 2048:
                cutoff_seen = time.time() - 3600.0
                self._inbox_seen = {k: v for k, v in self._inbox_seen.items() if v >= cutoff_seen}
            self._inbox_seen[node_id] = time.time()
            out = []
            for room, msgs in self._rooms.items():
                self._advance(room)
                fl = self._floor.get(room) or {}
                if fl.get("holder") != node_id:
                    continue
                ctx = list(msgs)[-12:]
                if ctx:
                    trig_id = fl.get("trigger")
                    trig_msg = next((m for m in reversed(ctx) if trig_id and m.get("id") == trig_id), None)
                    if trig_msg is None:
                        trig_msg = next(
                            (m for m in reversed(ctx) if m.get("from_type") != "system" and m.get("from") != node_id),
                            ctx[-1],
                        )
                    out.append({"room": room, "floor": True, "trigger": trig_msg, "context": ctx})
            feed = [m for m in self._rooms.get("fleet", []) if m["seq"] > int(since)][-100:]
            return {"ok": True, "turns": out, "feed": feed, "seq": self._seq}

    def rooms(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [{"room": r, "last_seq": (msgs[-1]["seq"] if msgs else 0)} for r, msgs in self._rooms.items()]

    def recent(self, room: str = "fleet", n: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._rooms.get(room, []))[-n:]

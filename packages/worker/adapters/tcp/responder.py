"""TcpResponder — a rules-driven host/acquirer/issuer simulator.

The flip side of :class:`~.adapter.TcpAdapter`: instead of *sending* messages and
asserting responses, the responder *listens* and answers — so PayProbe can stand
in for the switch, acquirer or HSM during loopback testing, with no real host.

It reuses the same framing config and protocol codecs as the adapter, so the two
interoperate over the same wire. Behaviour is data-driven: a list of **rules**
matches an incoming message (by MTI and/or field values) and dictates the reply
(set response fields, echo request fields, generate missing fields, decline, delay, or drop).
The first matching rule wins; otherwise a configurable default applies.

Config (JSON-friendly)::

    {
      "host": "127.0.0.1", "port": 7000, # no host: PAYPROBE_LISTEN_HOST
      "protocol": "iso8583",            # or "header_echo"
      "framing": { ... },               # same keys as the adapter
      "fields": { "<de>": {...} },      # DE table (defaults to 1987)
      "rules": [
        {"when": {"mti": "0200", "de": {"4": {"gte": "000000100000"}}},
         "respond": {"set": {"39": "61"}}},          # over-limit -> 61
        {"when": {"de": {"2": {"prefix": "400000"}}},
         "respond": {"set": {"39": "05"}}},          # BIN block -> 05
        {"when": {"mti": "0200"},
         "respond": {"set": {"39": "00", "38": "AUTH99"}}}
      ],
      "default": {"echo": ["11"], "generate": {"37": "random_rrn"}, "set": {"39": "00"}}
    }

Chaos / fault injection (see :mod:`.chaos`) can be added to deliberately
misbehave — inject latency, drop replies, corrupt frames, or hang up
mid-message — for resilience testing beyond the happy path. A ``chaos`` block
at the top level applies to every reply; a ``chaos`` block inside a rule's
``respond`` overrides it for matching messages::

    {
      "chaos": {"seed": 1, "drop_pct": 5,
                "latency_ms": {"min": 50, "max": 300, "pct": 25}},
      "rules": [
        {"when": {"mti": "0200"},
         "respond": {"set": {"39": "00"},
                     "chaos": {"malformed_pct": 100, "malformed_mode": "garbage"}}}
      ]
    }
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from typing import Any

from payprobe_common.network import listen_host

from . import framing, iso8583
from .chaos import ChaosEngine
from .link_keys import ExchangedMacKey, resolve_key_exchange

log = logging.getLogger(__name__)


def _match_condition(value: str, cond: Any) -> bool:
    """Does a request field ``value`` satisfy a rule condition?"""
    if isinstance(cond, dict):
        if "eq" in cond and value != str(cond["eq"]):
            return False
        if "prefix" in cond and not value.startswith(str(cond["prefix"])):
            return False
        if "contains" in cond and str(cond["contains"]) not in value:
            return False
        if "in" in cond and value not in [str(x) for x in cond["in"]]:
            return False
        if "gte" in cond and not (value >= str(cond["gte"])):
            return False
        return not ("lte" in cond and not value <= str(cond["lte"]))
    return value == str(cond)


def _is_request(mti: str) -> bool:
    """An ISO 8583 request (0100, 0200, 0220, 0420, 0800 …), never an answer."""
    return len(mti) == 4 and mti[2] in "02468"


def _corrupt_mac(wire: bytes, link_mac, values: dict) -> bytes:
    """``wire`` with the first byte of its MAC changed: a reply whose MAC
    doesn't hold, for testing the other side refuses it."""
    n = link_mac._field_bytes(link_mac.mac_field(values))
    field = link_mac.mac_field(values)
    mac = bytearray(wire[-n:])
    if field == "64" and n == 8:
        mac[0] ^= 0xFF
    else:  # hex digits: change the first one to another hex digit
        i = n - 16
        mac[i] = ord("0") if mac[i] != ord("0") else ord("1")
    return wire[:-n] + bytes(mac)


def _next_mti(mti: str) -> str:
    """Request -> response MTI (0200->0210, 0800->0810, …)."""
    if len(mti) == 4 and mti[2].isdigit():
        return mti[0] + mti[1] + str(int(mti[2]) + 1) + mti[3]
    return mti


class TcpResponder:
    def __init__(self, config: dict) -> None:
        self.config = config
        self.protocol = config.get("protocol", "iso8583")
        self.fields = config.get("fields") or iso8583.DEFAULT_FIELDS
        self.rules = config.get("rules", [])
        # A connection record's ``default`` is its default-instance flag (a bool),
        # never an action; only an action dict replaces the built-in default.
        default = config.get("default")
        self.default = (
            default if isinstance(default, dict) else {"echo": ["11", "37"], "set": {"39": "00"}}
        )

        # Dialect validation. A ``validate`` block turns the bound DE table + an
        # optional per-MTI presence matrix into an inbound conformance check::
        #
        #     "validate": {"mode": "warn"|"reject"|"off",
        #                  "on_error": {"39": "30"},
        #                  "presence": {"0200": {"mandatory": ["2","4","11"]}}}
        #
        # ``warn`` records violations on the decoded message (visible in the
        # trace) but still answers normally; ``reject`` short-circuits to a
        # format-error reply (DE 39 = 30 by default) before the rules run.
        vcfg = config.get("validate") or {}
        self.validate_mode = str(vcfg.get("mode", "off")).lower()
        self.validate_presence: dict = vcfg.get("presence") or {}
        self.validate_on_error: dict = vcfg.get("on_error") or {"39": "30"}

        f = config.get("framing", {})
        #: The one framing model (shared with the adapter, so a simulator can
        #: stand in for any host the adapter can talk to — fixed message header
        #: included). The scalar mirrors below are what the chaos engine, the
        #: proxy and tests read.
        self.frame_spec = framing.FrameSpec.from_config(config)
        self.prefix_bytes = self.frame_spec.prefix_bytes
        self.byte_order = self.frame_spec.byte_order
        self.length_encoding = self.frame_spec.length_encoding
        self.length_includes_prefix = self.frame_spec.length_includes_prefix
        self.length_includes_header = self.frame_spec.length_includes_header
        self.tpdu_bytes = self.frame_spec.tpdu_bytes
        self.tpdu_out = self.frame_spec.tpdu_out
        #: Text codec for ``header_echo`` bodies (legacy ``framing.encoding``).
        self.encoding = f.get("encoding", "ascii")
        #: ISO 8583 wire encoding profile (ADR-0011): a top-level ``encoding``
        #: (where a bound Message Format's ``definition.encoding`` is injected)
        #: or the legacy ``framing.encoding`` folded on read; a disagreeing pair
        #: is refused here, at construction, never silently picked.
        self.wire_encoding = iso8583.wire_encoding_from_config(config, protocol=self.protocol)
        self.mti_encoding = iso8583.mti_encoding(self.wire_encoding)
        #: Message authentication (ADR-0013): a resolved ``mac`` block, or None.
        #: Inbound MACs are verified in ``_decode``; a failure is a dialect
        #: violation (``_validate``) and, under ``on_failure: reject``, answered
        #: with the format-error reply whatever ``validate.mode`` says.
        #: A link whose MAC key the other side sends in its key changes
        #: (``mac.key_exchange``, see :mod:`.link_keys`): the key is taken in
        #: through an HSM, and every message is signed and checked under it.
        kx = resolve_key_exchange(config.get("mac")) if self.protocol == "iso8583" else None
        self.link_mac = ExchangedMacKey(kx, self.fields, self.wire_encoding) if kx else None
        self.mac_spec = (
            iso8583.mac_spec_from_config(config)
            if self.protocol not in ("header_echo", "payshield") and not kx
            else None
        )
        #: Answer each request as soon as its reply is ready, not in arrival
        #: order: a host link carries many requests at once, and one slow
        #: answer must not hold up the rest. Off keeps strict request order.
        self.concurrent = bool(config.get("concurrent", False))

        # header_echo specifics
        he = config.get("header_echo", {})
        self.header_bytes = int(he.get("header_bytes", 4))
        self.resp_cmd_bytes = int(he.get("response_command_bytes", 2))

        # chaos / fault injection — see chaos.py. A global block applies to
        # every reply; a rule's respond.chaos overrides it for matched messages.
        self.global_chaos: dict = config.get("chaos") or {}
        self.chaos = ChaosEngine(self.global_chaos.get("seed"))
        self.faults = 0  # count of replies in which a fault was injected
        self.invalid = 0  # count of requests that failed dialect validation

        self.received: list[dict] = []
        self._server: asyncio.AbstractServer | None = None
        #: Live client connections. ``stop()`` closes these too — otherwise
        #: ``server.close()`` only stops *accepting*, the established sockets keep
        #: being served by their handlers, and a client (e.g. a group member)
        #: never notices the simulator went away or reconnects to its restart.
        self._conns: set[asyncio.StreamWriter] = set()
        #: Per-connection liveness metadata for the Live Sessions view, keyed by
        #: the same writer used in ``_conns``: remote peer address, connect time,
        #: message count and last-seen. Populated/torn down alongside ``_conns``.
        self._conn_meta: dict[asyncio.StreamWriter, dict] = {}

        # -- live metrics (for the simulator dashboard) ----------------------
        #: wall-clock start of the current stats window (reset by reset_stats).
        self.started_at = time.time()
        #: request volume by MTI (iso8583) or command (header_echo).
        self.by_mti: dict[str, int] = {}
        #: reply volume by response code (DE39 / header-echo error). Dropped
        #: replies are bucketed under "(drop)".
        self.by_rc: dict[str, int] = {}

    # -- lifecycle -----------------------------------------------------------

    async def start(self) -> int:
        """Begin listening. Returns the bound port (useful when port=0). A
        config that names no host binds ``PAYPROBE_LISTEN_HOST``."""
        host = self.config.get("host") or listen_host()
        port = int(self.config.get("port", 0))
        self._server = await asyncio.start_server(self._handle, host, port)
        return self._server.sockets[0].getsockname()[1]

    @property
    def port(self) -> int | None:
        if self._server is not None and self._server.sockets:
            return self._server.sockets[0].getsockname()[1]
        return None

    async def stop(self) -> None:
        # Drop every live client connection so callers see the socket close and
        # reconnect to the next instance instead of lingering on a dead handler.
        # Must happen BEFORE wait_closed(): since Python 3.12 that call blocks
        # until every active connection is gone, so closing clients afterwards
        # deadlocks stop() whenever a client is still attached.
        for writer in list(self._conns):
            try:
                writer.close()
            except Exception as exc:  # noqa: BLE001 — best-effort teardown
                log.debug("responder: error closing client socket on stop: %s", exc)
        self._conns.clear()
        self._conn_meta.clear()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if getattr(self, "link_mac", None) is not None:
            await self.link_mac.close()

    async def serve_forever(self) -> None:
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    # -- metrics -------------------------------------------------------------

    def _response_code(self, action: dict) -> str:
        """The response code this reply will carry — DE39 for ISO 8583, or the
        header-echo error field — used for the response-code breakdown."""
        s = action.get("set") or {}
        if self.protocol == "header_echo":
            return str(s.get("error", action.get("error", "00")))
        return str(s.get("39", "00"))

    def set_chaos(self, cfg: dict | None) -> dict:
        """Swap the live global chaos block at runtime — the fault dial.

        Takes effect on the very next reply (``_handle`` re-merges the global
        block per message), no restart needed. Passing an empty/None config
        turns chaos off. A ``seed`` in the new block restarts the RNG stream so
        a dialed-in fault sequence is reproducible from this point. The config
        dict is kept in sync so save-as-simulator persists what is actually
        running.
        """
        cfg = dict(cfg or {})
        if cfg.get("seed") is not None:
            self.chaos = ChaosEngine(cfg.get("seed"))
        self.global_chaos = cfg
        self.config["chaos"] = cfg
        return cfg

    def reset_stats(self) -> None:
        """Clear the live counters and traffic log (the "clear stats" action)."""
        self.received.clear()
        self.faults = 0
        self.invalid = 0
        self.by_mti.clear()
        self.by_rc.clear()
        self.started_at = time.time()

    def peers(self) -> list[dict]:
        """Live inbound client connections for the Live Sessions view.

        One row per established socket: the remote ``peer`` (``host:port``), when
        it connected, how many frames it has sent, and how long it has been idle.
        """
        now = time.time()
        rows: list[dict] = []
        for meta in self._conn_meta.values():
            since = meta.get("since", now)
            last = meta.get("last", since)
            rows.append(
                {
                    "peer": meta.get("peer") or "?",
                    "since": round(since, 3),
                    "connected_s": round(now - since, 1),
                    "messages": meta.get("msgs", 0),
                    "idle_s": round(now - last, 1),
                }
            )
        rows.sort(key=lambda r: r["since"])
        return rows

    def stats(self) -> dict:
        """Snapshot of cumulative traffic for the metrics dashboard."""
        elapsed = max(1e-6, time.time() - self.started_at)
        total = len(self.received)
        return {
            "received": total,
            "faults": self.faults,
            "invalid": self.invalid,
            "elapsed_s": round(elapsed, 1),
            "avg_rps": round(total / elapsed, 2),
            "by_mti": dict(self.by_mti),
            "by_response_code": dict(self.by_rc),
        }

    # -- connection handling -------------------------------------------------

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._conns.add(writer)
        peer = writer.get_extra_info("peername")
        peer_str = f"{peer[0]}:{peer[1]}" if isinstance(peer, tuple) else str(peer)
        self._conn_meta[writer] = {
            "peer": peer_str,
            "since": time.time(),
            "msgs": 0,
            "last": time.time(),
        }
        tasks: set[asyncio.Task] = set()
        lock = asyncio.Lock()
        try:
            while True:
                body = await self._read_frame(reader)
                if body is None:
                    break
                parsed = self._decode(body)
                self.received.append(parsed)
                meta = self._conn_meta.get(writer)
                if meta is not None:
                    meta["msgs"] += 1
                    meta["last"] = time.time()
                # metric: count this request by MTI (iso) / command (header_echo)
                mkey = parsed.get("mti") or parsed.get("command") or "?"
                self.by_mti[mkey] = self.by_mti.get(mkey, 0) + 1
                if self.concurrent:
                    task = asyncio.create_task(self._answer(parsed, body, writer, lock))
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)
                    continue
                if not await self._answer(parsed, body, writer, lock):
                    break
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001
            log.warning("Responder connection error: %s", exc)
        finally:
            for task in list(tasks):
                task.cancel()
            self._conns.discard(writer)
            self._conn_meta.pop(writer, None)
            try:
                writer.close()
            except Exception as exc:  # noqa: BLE001 — best-effort teardown
                log.debug("responder: error closing client socket: %s", exc)

    async def _answer(
        self, parsed: dict, body: bytes, writer: asyncio.StreamWriter, lock: asyncio.Lock
    ) -> bool:
        """Work out and send the reply to one request. False when the
        connection is to be closed (a chaos hang-up mid-message)."""
        try:
            return await self._answer_one(parsed, body, writer, lock)
        except (ConnectionResetError, BrokenPipeError):
            return False
        except Exception as exc:
            if not self.concurrent:
                raise
            log.warning("Responder connection error: %s", exc)
            writer.close()
            return False

    async def _answer_one(
        self, parsed: dict, body: bytes, writer: asyncio.StreamWriter, lock: asyncio.Lock
    ) -> bool:
        # Dialect validation (iso8583 only). In ``reject`` mode a
        # non-conformant request is answered with a format-error reply
        # instead of running the rules; in ``warn`` mode the violations
        # are recorded on the message and normal resolution continues.
        violations = self._validate(parsed)
        if violations:
            self.invalid += 1
            parsed["validation"] = violations
        refusal = await self._check_link_mac(parsed, body) if self.link_mac else None
        if refusal is not None:
            action = refusal
        elif violations and (self.validate_mode == "reject" or parsed.get("mac_reject")):
            action = self._format_error_action(parsed)
        else:
            action = await self._resolve_async(parsed)

        # roll chaos: merge global block with this rule's override
        merged = {**self.global_chaos, **(action.get("chaos") or {})}
        outcome = self.chaos.plan(merged)
        if outcome.active:
            self.faults += 1
            parsed["chaos"] = outcome.summary()

        # drop: legacy respond.drop or a chaos drop -> no reply (timeout)
        if action.get("drop") or outcome.drop:
            self.by_rc["(drop)"] = self.by_rc.get("(drop)", 0) + 1
            return True

        # metric: count the reply by its response code
        rc = self._response_code(action)
        self.by_rc[rc] = self.by_rc.get(rc, 0) + 1

        # latency: legacy delay_ms plus any chaos latency/jitter
        delay = action.get("delay_ms", 0) + outcome.latency_ms
        if delay:
            await asyncio.sleep(delay / 1000)

        if self.link_mac is not None:
            mti, values = self._reply_values(parsed, action)
            try:
                resp = await self.link_mac.sign(mti, values)
            except Exception as exc:  # noqa: BLE001 — an answer that can't be signed isn't sent
                log.warning(
                    "answer to %s not sent: it couldn't be signed: %s", parsed.get("mti"), exc
                )
                self.by_rc["(unsigned)"] = self.by_rc.get("(unsigned)", 0) + 1
                return True
            if action.get("mis_sign"):
                resp = _corrupt_mac(resp, self.link_mac, values)
        else:
            resp = self._encode(parsed, action)
        frame = self._frame(resp)

        if outcome.malformed:
            frame = self.chaos.corrupt(
                frame,
                outcome.malformed,
                prefix_bytes=self.prefix_bytes,
                byte_order=self.byte_order,
                length_encoding=self.length_encoding,
                mti_encoding=self.mti_encoding,
                header_bytes=len(self.frame_spec.fixed_out),
                frame_spec=self.frame_spec,
            )

        async with lock:
            if outcome.partial:
                # send only part of the frame, then hang up mid-message so
                # the client sees a truncated / partial read.
                n = self.chaos.partial_len(frame, outcome.partial_bytes)
                writer.write(frame[:n])
                await writer.drain()
                if self.concurrent:
                    writer.close()
                return False

            writer.write(frame)
            await writer.drain()
        return True

    # -- exchanged MAC keys (see link_keys) ---------------------------------

    #: What a refusal carries back from the request it refuses.
    REFUSAL_ECHO = ["2", "3", "4", "7", "11", "12", "13", "32", "37", "41", "42", "49", "70"]

    async def _check_link_mac(self, parsed: dict, body: bytes) -> dict | None:
        """Check the request's MAC and take in a key change. Returns the
        refusal to send instead of running the flow, or None to go on.

        A request whose MAC doesn't hold is never acted on: it is answered with
        63, security violation, as a switch tells the other side its signature
        failed. A key change is answered 00 once its key is in use (the
        acceptance is signed under the new key), or with the code that refused
        it, and the key in use stays. A key change may come unsigned."""
        mti = str(parsed.get("mti", ""))
        if not _is_request(mti):
            return None
        key_change = self.link_mac.is_key_change(parsed)
        mac_field = self.link_mac.mac_field(parsed.get("de_list") or [])
        signed = bool((parsed.get("de") or {}).get(mac_field))
        # A key change may come unsigned whatever key is in use: the other side
        # may have retired its keys and be starting again.
        why = None if key_change and not signed else await self.link_mac.verify(body, parsed)
        if why is not None:
            parsed.setdefault("validation", []).append(why)
            parsed["mac"] = {"ok": False, "error": why}
            if self.link_mac.spec["on_failure"] == "reject":
                log.warning("refused message type %s: %s", mti, why)
                return {"echo": self.REFUSAL_ECHO, "set": {"39": "63"}}
        elif signed:
            parsed["mac"] = {"ok": True, "error": None}
        if key_change:
            code = await self.link_mac.take_key_change(parsed)
            if code != "00":
                return {"echo": ["7", "11", "70"], "set": {"39": code}}
        return None

    # -- framing (the same FrameSpec as TcpAdapter) -------------------------

    def _frame(self, body: bytes) -> bytes:
        return self.frame_spec.frame(body)

    async def _read_frame(self, reader: asyncio.StreamReader) -> bytes | None:
        try:
            frame = await self.frame_spec.read_frame(reader)
        except asyncio.IncompleteReadError:
            return None
        if frame is None:
            return b""
        return frame[1]

    # -- protocol decode / encode -------------------------------------------

    def _decode(self, body: bytes) -> dict:
        if self.protocol == "header_echo":
            text = body.decode(self.encoding, errors="replace")
            hb, rcb = self.header_bytes, self.resp_cmd_bytes
            return {
                "header": text[:hb],
                "command": text[hb : hb + rcb],
                "data": text[hb + rcb :],
                "raw": text,
            }
        if self.mac_spec:
            parsed = iso8583.mac.unpack_and_verify(
                body,
                self.fields,
                self.wire_encoding,
                self.mac_spec,
                iso8583.mac_algorithm(self.mac_spec),
            )
        else:
            parsed = iso8583.unpack(body, self.fields, self.wire_encoding)
        out = {
            "mti": parsed["mti"],
            "de": {k: v.get("value") for k, v in parsed["fields"].items()},
            #: every DE bit set in the bitmap (a superset of the keys in ``de``
            #: when decoding stopped early on an unknown field) — used by
            #: dialect validation to flag DEs the format does not define.
            "de_list": parsed["de_list"],
        }
        subs = {
            k: {s: e.get("value") for s, e in v["subfields"].items()}
            for k, v in parsed["fields"].items()
            if isinstance(v.get("subfields"), dict)
        }
        if subs:
            #: subfields of composite DEs (Postilion's 127): ``${request.sub.127.10}``
            out["sub"] = subs
        if parsed.get("truncated"):
            out["decode_error"] = parsed.get("error")
        if "mac" in parsed:
            out["mac"] = parsed["mac"]
        if (emv := iso8583.emv_tags(out["de"])) is not None:
            out["emv"] = emv  # {tag: hex} view of DE 55 for rules / traces (ADR-0013)
        return out

    def _encode(self, parsed: dict, action: dict) -> bytes:
        if self.protocol == "header_echo":
            header = parsed.get("header", "")
            # An action carrying a full raw response text (the shape of an HSM
            # client's answer, echoed via ``${<relay_id>.response}``) is replayed
            # verbatim under the CLIENT's header — response command + error code
            # + data byte-exact, correlation intact. Explicit command/set keys
            # take the field-wise path below instead.
            raw = action.get("raw")
            if (
                isinstance(raw, str)
                and len(raw) > self.header_bytes
                and "command" not in action
                and "set" not in action
            ):
                return f"{header}{raw[self.header_bytes :]}".encode(self.encoding)
            command = action.get("command", parsed.get("command", ""))
            # ``error_code`` is the shaped-response key — accepted so a reply of
            # ``${<relay_id>.response}`` echoes an upstream answer directly.
            error = action.get("set", {}).get(
                "error", action.get("error", action.get("error_code", "00"))
            )
            data = action.get("data", parsed.get("data", ""))
            return f"{header}{command}{error}{data}".encode(self.encoding)
        # iso8583
        mti, values = self._reply_values(parsed, action)
        if self.mac_spec:
            return iso8583.mac.pack_with_mac(
                mti,
                values,
                self.fields,
                self.wire_encoding,
                self.mac_spec,
                iso8583.mac_algorithm(self.mac_spec),
            )
        return iso8583.pack(mti, values, self.fields, self.wire_encoding)

    def _reply_values(self, parsed: dict, action: dict) -> tuple[str, dict]:
        """The reply's MTI and DE values: echoed, copied, set and generated."""
        req_de = parsed.get("de", {})
        values: dict[str, str] = {}
        for de in action.get("echo", []):
            if str(de) in req_de and req_de[str(de)] is not None:
                values[str(de)] = req_de[str(de)]
        # A full DE map (``fields``/``values``) is taken wholesale — this is the
        # shape of an adapter's shaped response, so a reply node whose payload is
        # ``${<relay_id>.response}`` returns the upstream's answer as-is.
        # Explicit ``set`` entries below still override individual DEs.
        full = action.get("fields") or action.get("values")
        if isinstance(full, dict):
            for de, val in full.items():
                if val is not None:
                    values[str(de)] = str(val)
        for de, val in (action.get("set") or {}).items():
            values[str(de)] = str(val)
        # generate: create field if not present (e.g., RRN if missing)
        for de, gen_spec in (action.get("generate") or {}).items():
            if str(de) not in values or not values[str(de)]:
                if gen_spec == "random_rrn":
                    # sized to the bound table (DE 37 is an12 in every ISO 8583
                    # dialect); the codec would zero-fill a short one, but a
                    # random value should use every digit
                    width = int((self.fields.get(str(de)) or {}).get("length") or 12)
                    values[str(de)] = "".join(str(random.randint(0, 9)) for _ in range(width))
                elif isinstance(gen_spec, str):
                    values[str(de)] = gen_spec
        values.setdefault("39", "00")
        mti = action.get("mti") or _next_mti(parsed.get("mti", "0200"))
        # an answer never carries the request's MAC: it is signed on its own
        if self.link_mac is not None:
            values.pop("64", None)
            values.pop("128", None)
        return mti, values

    # -- rule resolution -----------------------------------------------------

    async def _resolve_async(self, parsed: dict) -> dict:
        """Async resolution hook used by ``_handle``. The base responder is
        rules-driven and synchronous; subclasses (e.g. the participant-flow
        responder) override this to compute the reply action asynchronously."""
        return self._resolve(parsed)

    # -- dialect validation --------------------------------------------------

    def _validate(self, parsed: dict) -> list[str]:
        """Check an inbound iso8583 message against the bound dialect. Returns
        the list of violations (empty when off, non-iso, or conformant)."""
        if "de" not in parsed:
            return []
        issues: list[str] = []
        if self.validate_mode != "off":
            issues = iso8583.iso_validate(
                parsed.get("mti", ""),
                self.fields,
                parsed.get("de", {}),
                parsed.get("de_list"),
                self.validate_presence,
            )
        if self.mac_spec:
            verdict = parsed.get("mac") or {}
            if verdict.get("ok") is not True:
                issues.append(
                    verdict.get("error") or f"DE {self.mac_spec['field']}: no MAC present"
                )
                parsed["mac_reject"] = self.mac_spec["on_failure"] == "reject"
        return issues

    def _format_error_action(self, parsed: dict) -> dict:
        """Reply used when a request fails validation in ``reject`` mode — a
        format-error response code (DE 39 = 30 by default) echoing the STAN."""
        return {"echo": ["11", "37"], "set": dict(self.validate_on_error)}

    def _resolve(self, parsed: dict) -> dict:
        for rule in self.rules:
            if self._matches(rule.get("when", {}), parsed):
                return rule.get("respond", {})
        return dict(self.default)

    def _matches(self, when: dict, parsed: dict) -> bool:
        if self.protocol == "header_echo":
            return not (
                "command" in when
                and not _match_condition(parsed.get("command", ""), when["command"])
            )
        if "mti" in when and parsed.get("mti") != when["mti"]:
            return False
        req_de = parsed.get("de", {})
        for de, cond in (when.get("de") or {}).items():
            if not _match_condition(str(req_de.get(str(de), "")), cond):
                return False
        if when.get("emv"):
            emv = parsed.get("emv") or {}
            for tag, cond in when["emv"].items():
                if not _match_condition(str(emv.get(str(tag).upper(), "")), cond):
                    return False
        return True

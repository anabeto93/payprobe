"""Exchanged MAC keys: a signed ISO 8583 link whose key the other side sends.

On many host-to-host links (Postilion-like switches among them) the MAC key is
not configured: the side that is key master sends a new one in a network
management key change (an 0800 with DE 70 = 101), wrapped under the link's zone
master key (ZMK) and followed by its check value. The receiver has its HSM take
the key in under the ZMK (payShield ``A6``), checks the check value, and from
then on signs and checks every message under it (``M6`` / ``M8``). No clear key
is ever held here: only the ZMK and working keys as the HSM returns them, under
its LMK.

Config, a ``key_exchange`` block inside a responder's ``mac`` block::

    "mac": {
      "field": "auto",                # 64 when no DE past 64 is present, else 128
      "on_failure": "reject",
      "key_exchange": {
        "field": "125",               # where the wrapped key + check value ride
        "network_code": "101",        # DE 70 of a key change
        "zmk": "U42BB…",              # the ZMK under the HSM's LMK
        "zmk_check_value": "08D7B4",  # refuse to run under any other ZMK
        "form": "tr31",               # tr31 key blocks, or variant cryptograms
        "key_type": "008",            # ZAK
        "algorithm": "3",             # ISO 9797-1 MAC algorithm 1 or 3
        "padding": "1",               # ISO 9797-1 padding method
        "hsm": {"host": "127.0.0.1", "port": 1500, "header_bytes": 4,
                "response_timeout_sec": 2}
      }
    }

The MAC covers every wire byte before the MAC field. DE 64 carries it as eight
bytes; DE 128 as the field's table says (sixteen hex digits where it is
characters). Until the link has a key, only network management crosses
unsigned; once it has one, every message must carry a MAC that holds under the
key in use or the one before it.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from . import iso8583

log = logging.getLogger(__name__)

#: Response codes a switch commonly answers a key change or a MAC with.
APPROVED = "00"
FORMAT_ERROR = "30"
SECURITY_VIOLATION = "63"
SYSTEM_MALFUNCTION = "96"

_CHECK_VALUE_DIGITS = 6
_MAC_BYTES = 8
_CHECK_VALUE = re.compile(r"^[0-9A-Fa-f]{6}$")
_VARIANT = re.compile(r"^[UXTY]?([0-9A-Fa-f]{32}|[0-9A-Fa-f]{48})$")
_TR31 = re.compile(r"^[ABCD]([0-9]{4})[0-9A-Z]+$")


class KeyExchangeError(ValueError):
    """The ``key_exchange`` block is not usable."""


def resolve_key_exchange(mac: Any) -> dict | None:
    """The normalised ``mac`` block of a link whose key is exchanged, or None."""
    if not isinstance(mac, dict) or not isinstance(mac.get("key_exchange"), dict):
        return None
    kx = mac["key_exchange"]
    hsm = kx.get("hsm") or {}
    if not kx.get("zmk"):
        raise KeyExchangeError("mac.key_exchange.zmk is required: the ZMK under the HSM's LMK")
    form = str(kx.get("form", "tr31")).lower()
    if form not in ("tr31", "variant"):
        raise KeyExchangeError(f"mac.key_exchange.form must be tr31 or variant, got {form!r}")
    field = str(mac.get("field", "auto")).lower()
    if field not in ("auto", "64", "128"):
        raise KeyExchangeError(f"mac.field must be auto, 64 or 128, got {field!r}")
    on_failure = str(mac.get("on_failure", "reject")).lower()
    if on_failure not in ("warn", "reject"):
        raise KeyExchangeError(f"mac.on_failure must be warn or reject, got {on_failure!r}")
    algorithm = str(kx.get("algorithm", "3"))
    padding = str(kx.get("padding", "1"))
    if algorithm not in ("1", "3") or padding not in ("0", "1", "2"):
        raise KeyExchangeError("mac.key_exchange: algorithm is 1 or 3, padding 0, 1 or 2")
    return {
        "field": field,
        "on_failure": on_failure,
        "key_field": str(kx.get("field", "125")),
        "network_code": str(kx.get("network_code", "101")),
        "zmk": str(kx["zmk"]),
        "zmk_check_value": str(kx.get("zmk_check_value", "")).upper(),
        "form": form,
        "key_type": str(kx.get("key_type", "008")),
        "algorithm": algorithm,
        "padding": padding,
        "hsm": {
            "host": hsm.get("host", "127.0.0.1"),
            "port": int(hsm.get("port", 1500)),
            "header_bytes": int(hsm.get("header_bytes", 4)),
            "timeout": float(hsm.get("response_timeout_sec", 2)),
        },
    }


class HsmError(RuntimeError):
    """The HSM didn't answer, or answered with an error code."""

    def __init__(self, command: str, code: str):
        super().__init__(f"{command} answered {code}")
        self.code = code


class ExchangedMacKey:
    """The MAC key of one listening link: taken in from the other side's key
    changes through a payShield HSM, used to sign and check every message."""

    def __init__(self, spec: dict, fields: dict[str, dict], encoding: Any) -> None:
        self.spec = spec
        self.fields = fields
        self.encoding = encoding
        #: working keys under the LMK: the one in use and the one before it
        self.current: str | None = None
        self.previous: str | None = None
        self.check_value: str | None = None
        self._zmk_holds = False
        self._hsm = None

    # -- the HSM ----------------------------------------------------------------

    def _connection(self):
        if self._hsm is None:
            from ..hsm.adapter import _HsmConnection

            h = self.spec["hsm"]
            # Latin-1 keeps every byte of a binary MAC message block.
            self._hsm = _HsmConnection(
                h["host"],
                h["port"],
                header_bytes=h["header_bytes"],
                prefix_bytes=2,
                byte_order="big",
                encoding="latin-1",
                timeout=h["timeout"],
            )
        return self._hsm

    async def _call(self, command: str, data: str) -> tuple[str, str]:
        conn = self._connection()
        try:
            parsed = await conn.send(command, data)
        except Exception:
            # a dropped or stuck HSM socket is opened again on the next call
            await conn.close()
            self._hsm = None
            raise
        return parsed["error_code"], parsed["data"]

    async def close(self) -> None:
        if self._hsm is not None:
            await self._hsm.close()
            self._hsm = None

    async def _check_zmk(self) -> None:
        if self._zmk_holds:
            return
        want = self.spec["zmk_check_value"]
        if want:
            zmk = self.spec["zmk"]
            length_flag = {16: "0", 33: "1", 49: "2"}.get(len(zmk), "1")
            code, data = await self._call("BU", f"00{length_flag}{zmk}")
            if code != APPROVED:
                raise HsmError("BU", code)
            if not data.upper().startswith(want):
                raise HsmError("BU", "the ZMK's check value isn't the key sheet's")
        self._zmk_holds = True

    # -- key change -------------------------------------------------------------

    def is_key_change(self, parsed: dict) -> bool:
        de = parsed.get("de") or {}
        return (
            str(parsed.get("mti", "")).startswith("08")
            and _is_request(str(parsed.get("mti", "")))
            and de.get("70") == self.spec["network_code"]
        )

    async def take_key_change(self, parsed: dict) -> str:
        """Take in the key a key change carries. Returns the response code: 00
        when it is in use, 30 when it can't be read, 63 when it isn't under the
        link's ZMK or its check value doesn't hold, 96 when the HSM can't be
        reached. A refused key leaves the key in use as it was."""
        value = str((parsed.get("de") or {}).get(self.spec["key_field"]) or "")
        wrapped, check = value[:-_CHECK_VALUE_DIGITS], value[-_CHECK_VALUE_DIGITS:]
        if not wrapped or not _CHECK_VALUE.match(check) or not self._readable(wrapped):
            log.warning(
                "key change refused: field %s isn't a key and its check value",
                self.spec["key_field"],
            )
            return FORMAT_ERROR
        if self.spec["form"] == "tr31":
            under_zmk = "R" + wrapped
        else:
            under_zmk = wrapped.upper() if wrapped[:1] in "UXTYuxty" else "X" + wrapped.upper()
        try:
            await self._check_zmk()
            code, data = await self._call(
                "A6", f"{self.spec['key_type']}{self.spec['zmk']}{under_zmk}U"
            )
        except HsmError as exc:
            log.warning("key change refused: %s", exc)
            return SECURITY_VIOLATION
        except Exception as exc:  # noqa: BLE001 — no HSM, no key
            log.warning("key change refused: the HSM didn't answer: %s", exc)
            return SYSTEM_MALFUNCTION
        if code != APPROVED or len(data) <= _CHECK_VALUE_DIGITS:
            log.warning("key change refused: A6 answered %s", code)
            return SECURITY_VIOLATION
        token, theirs = data[:-_CHECK_VALUE_DIGITS], data[-_CHECK_VALUE_DIGITS:]
        if theirs.upper() != check.upper():
            log.warning("key change refused: check value %s, the HSM's %s", check, theirs)
            return SECURITY_VIOLATION
        self.previous, self.current, self.check_value = self.current, token, check.upper()
        log.info("took the new MAC key, check value %s", self.check_value)
        return APPROVED

    def _readable(self, wrapped: str) -> bool:
        if self.spec["form"] == "variant":
            return bool(_VARIANT.match(wrapped))
        m = _TR31.match(wrapped)
        return bool(m) and int(m.group(1)) == len(wrapped)

    # -- MAC ----------------------------------------------------------------------

    def mac_field(self, des) -> str:
        if self.spec["field"] != "auto":
            return self.spec["field"]
        return (
            "128"
            if any(int(str(d).partition(".")[0]) > 64 for d in des if str(d) != "128")
            else "64"
        )

    def _field_bytes(self, field: str) -> int:
        """Wire bytes the MAC field takes at the end of a message: its value and
        its length indicator, where it has one."""
        from payprobe_common.iso8583 import codec

        spec = self.fields[field]
        fo = codec.field_options(spec, codec.resolve_encoding(self.encoding))
        body, count = codec.encode_value("0" * 16, spec, fo)
        if spec.get("len_type", "fixed") != "fixed":
            body = codec.encode_length(count, codec.LEN_PREFIX[spec["len_type"]], fo) + body
        return len(body)

    async def _mac(
        self, command: str, key: str, data: bytes, supplied: str = ""
    ) -> tuple[str, str]:
        s = self.spec
        # one block, binary input, a 16-digit MAC
        head = f"001{s['algorithm']}{s['padding']}{s['key_type']}{key}{len(data):04X}"
        return await self._call(command, head + data.decode("latin-1") + supplied)

    async def sign(self, mti: str, values: dict) -> bytes:
        """The message packed with its MAC under the key in use; unsigned while
        the link has no key."""
        values = {str(k): v for k, v in values.items() if str(k) not in ("64", "128")}
        if self.current is None:
            return iso8583.pack(mti, values, self.fields, self.encoding)
        field = self.mac_field(values)
        wire = iso8583.pack(mti, {**values, field: "0" * 16}, self.fields, self.encoding)
        coverage = wire[: -self._field_bytes(field)]
        code, data = await self._mac("M6", self.current, coverage)
        if code != APPROVED or len(data) != 16:
            raise HsmError("M6", code)
        return iso8583.pack(mti, {**values, field: data.upper()}, self.fields, self.encoding)

    async def verify(self, body: bytes, parsed: dict) -> str | None:
        """Why the message's MAC doesn't hold, or None when it does (or when it
        may cross unsigned: network management before the link has a key)."""
        de = parsed.get("de") or {}
        mti = str(parsed.get("mti", ""))
        field = self.mac_field(parsed.get("de_list") or de.keys())
        value = de.get(field)
        if value in (None, ""):
            if self.current is None and mti.startswith("08"):
                return None
            return f"DE {field}: no MAC on a link that signs its messages"
        if self.current is None:
            return f"DE {field}: a MAC, and the link has no key yet"
        try:
            mac = bytes.fromhex(str(value))
        except ValueError:
            return f"DE {field}: its MAC can't be read"
        if len(mac) != _MAC_BYTES:
            return f"DE {field}: its MAC can't be read"
        coverage = body[: -self._field_bytes(field)]
        for key in (self.current, self.previous):
            if key is None:
                continue
            try:
                code, _ = await self._mac("M8", key, coverage, mac.hex().upper())
            except Exception as exc:  # noqa: BLE001
                return f"DE {field}: the HSM didn't check the MAC: {exc}"
            if code == APPROVED:
                return None
        return f"DE {field}: its MAC doesn't hold"


def _is_request(mti: str) -> bool:
    return len(mti) == 4 and mti[2] in "02468"


__all__ = ["ExchangedMacKey", "HsmError", "KeyExchangeError", "resolve_key_exchange"]

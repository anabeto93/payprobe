"""A signed link whose MAC key the other side sends: the responder takes each
key change's key in through the payShield simulator (A6 under the ZMK), then
checks every request's MAC (M8) and signs every answer (M6) under it."""

from __future__ import annotations

import asyncio
import copy

import pytest

from payprobe_common.iso8583 import ISO8583_1987, pack, unpack
from worker.adapters.hsm import key_block
from worker.adapters.hsm.lmk import kcv6
from worker.adapters.hsm.payshield import PayShieldSimulator
from worker.adapters.tcp.flow_responder import FlowResponder
from worker.adapters.tcp.link_keys import KeyExchangeError, resolve_key_exchange
from worker.adapters.tcp.responder import TcpResponder
from worker.engine import crypto_tools as ct

#: The published test ZMK, and it under the Thales variant test LMK.
ZMK_CLEAR = "0123456789ABCDEFFEDCBA9876543210"
ZMK_UNDER_LMK = "U42BBE7D9A0A55D0EBDE055DE2791ACCD"
MAC_KEY = "89ABCDEF0123456776543210FEDCBA98"

FIELDS = copy.deepcopy(ISO8583_1987)
FIELDS.update(
    {
        "125": {
            "name": "Network management information",
            "len_type": "lllvar",
            "length": 999,
            "type": "ans",
        },
        "127": {
            "name": "Postilion private data",
            "len_type": "llllllvar",
            "length": 999999,
            "type": "b",
            "subfield_bitmap": "binary",
            "subfields": {"10": {"name": "CVV2", "len_type": "fixed", "length": 3, "type": "n"}},
        },
        "128": {
            "name": "Message authentication code",
            "len_type": "lllvar",
            "length": 999,
            "type": "ans",
        },
    }
)
WIRE = {"bitmap": "binary", "binary": "raw"}


def tr31(key: str, zmk: str = ZMK_CLEAR) -> str:
    header = key_block.Header(key_block.VERSION_B, "M3", "T", "C")
    return key_block.wrap(bytes.fromhex(zmk), header, bytes.fromhex(key))


def mac_of(key: str, data: bytes) -> str:
    return ct.iso9797_mac(key, ct.iso9797_pad(data, 1), 3).hex().upper()


def signed(mti: str, values: dict, key: str = MAC_KEY) -> bytes:
    """A message signed the way the other side signs it: the MAC over every byte
    before the MAC field, in 64 (eight bytes) or, with a field past 64, in 128."""
    field = "128" if any(int(k.partition(".")[0]) > 64 for k in values) else "64"
    wire = pack(mti, {**values, field: "0" * 16}, FIELDS, WIRE)
    n = 8 if field == "64" else 19
    return pack(mti, {**values, field: mac_of(key, wire[:-n])}, FIELDS, WIRE)


def mac_holds(wire: bytes, key: str = MAC_KEY) -> bool:
    parsed = unpack(wire, FIELDS, WIRE)
    if "128" in parsed["fields"]:
        return parsed["fields"]["128"]["value"] == mac_of(key, wire[:-19])
    if "64" in parsed["fields"]:
        return parsed["fields"]["64"]["value"] == mac_of(key, wire[:-8])
    return False


class Link:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer

    async def send(self, body: bytes) -> None:
        self.writer.write(len(body).to_bytes(2, "big") + body)
        await self.writer.drain()

    async def read(self, timeout: float = 3) -> bytes | None:
        try:
            head = await asyncio.wait_for(self.reader.readexactly(2), timeout)
        except TimeoutError:
            return None
        return await self.reader.readexactly(int.from_bytes(head, "big"))

    async def ask(self, body: bytes, timeout: float = 3) -> bytes | None:
        await self.send(body)
        return await self.read(timeout)


def key_change(
    stan: str, key: str = MAC_KEY, zmk: str = ZMK_CLEAR, check: str | None = None
) -> dict:
    return {
        "7": "1126120000",
        "11": stan,
        "70": "101",
        "125": tr31(key, zmk) + (check or kcv6(key)),
    }


@pytest.fixture
async def hsm():
    sim = PayShieldSimulator({"host": "127.0.0.1", "port": 0, "lmk_scheme": "thales-variant"})
    port = await sim.start()
    yield port
    await sim.stop()


def switch_config(hsm_port: int, **extra) -> dict:
    return {
        "host": "127.0.0.1",
        "port": 0,
        "protocol": "iso8583",
        "framing": {"length_prefix_bytes": 2, "length_byte_order": "big"},
        "encoding": WIRE,
        "fields": FIELDS,
        "mac": {
            "field": "auto",
            "on_failure": "reject",
            "key_exchange": {
                "field": "125",
                "zmk": ZMK_UNDER_LMK,
                "zmk_check_value": "08D7B4",
                "form": "tr31",
                "hsm": {"host": "127.0.0.1", "port": hsm_port},
            },
        },
        "rules": [
            {
                "when": {"mti": "0800"},
                "respond": {"mti": "0810", "echo": ["7", "11", "70"], "set": {"39": "00"}},
            },
            {
                "when": {"de": {"4": {"eq": "000000005100"}}},
                "respond": {"echo": ["4", "11"], "set": {"39": "51"}},
            },
        ],
        "default": {"echo": ["4", "11"], "set": {"39": "00"}},
        **extra,
    }


@pytest.fixture
async def switch(hsm):
    responder = TcpResponder(switch_config(hsm))
    port = await responder.start()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    yield Link(reader, writer), responder
    writer.close()
    await responder.stop()


def field(wire: bytes, de: str) -> str | None:
    entry = unpack(wire, FIELDS, WIRE)["fields"].get(de)
    return entry["value"] if entry else None


async def test_a_key_change_is_taken_in_and_its_acceptance_signed_under_the_new_key(switch):
    link, responder = switch
    answer = await link.ask(pack("0800", key_change("000001"), FIELDS, WIRE))
    assert field(answer, "39") == "00"
    assert mac_holds(answer)
    assert responder.link_mac.check_value == kcv6(MAC_KEY)


async def test_a_signed_payment_carrying_127_is_approved_and_answered_signed(switch):
    link, _ = switch
    await link.ask(pack("0800", key_change("000001"), FIELDS, WIRE))
    answer = await link.ask(
        signed("0200", {"3": "000000", "4": "000000001000", "11": "000002", "127.10": "123"})
    )
    assert field(answer, "39") == "00"
    assert field(answer, "11") == "000002"
    assert mac_holds(answer)


async def test_a_payment_whose_mac_does_not_hold_is_refused_63_and_never_acted_on(switch):
    link, _responder = switch
    await link.ask(pack("0800", key_change("000001"), FIELDS, WIRE))
    wrong = signed("0200", {"4": "000000005100", "11": "000003", "127.10": "123"}, key="11" * 16)
    answer = await link.ask(wrong)
    assert field(answer, "39") == "63"  # refused, not the 51 the rules would give
    assert mac_holds(answer)


async def test_an_unsigned_payment_on_a_signed_link_is_refused(switch):
    link, _ = switch
    await link.ask(pack("0800", key_change("000001"), FIELDS, WIRE))
    answer = await link.ask(pack("0200", {"4": "000000001000", "11": "000004"}, FIELDS, WIRE))
    assert field(answer, "39") == "63"


async def test_a_payment_before_the_link_has_a_key_is_refused(switch):
    link, _ = switch
    answer = await link.ask(signed("0200", {"4": "000000001000", "11": "000005"}))
    assert field(answer, "39") == "63"


async def test_network_management_crosses_unsigned_until_the_link_has_a_key(switch):
    link, _ = switch
    answer = await link.ask(
        pack("0800", {"7": "1126120000", "11": "000006", "70": "301"}, FIELDS, WIRE)
    )
    assert field(answer, "39") == "00"
    assert field(answer, "128") is None and field(answer, "64") is None


async def test_an_echo_whose_mac_does_not_hold_is_answered_63(switch):
    link, _ = switch
    await link.ask(pack("0800", key_change("000001"), FIELDS, WIRE))
    echo = {"7": "1126120000", "11": "000007", "70": "301"}
    assert field(await link.ask(signed("0800", echo)), "39") == "00"
    assert field(await link.ask(signed("0800", echo, key="22" * 16)), "39") == "63"


async def test_a_key_with_a_wrong_check_value_is_refused_and_the_key_in_use_stays(switch):
    link, responder = switch
    await link.ask(pack("0800", key_change("000001"), FIELDS, WIRE))
    other = "FEDCBA98765432100123456789ABCDEF"
    answer = await link.ask(signed("0800", key_change("000008", key=other, check="000000")))
    assert field(answer, "39") == "63"
    assert mac_holds(answer)  # signed under the key still in use
    assert responder.link_mac.check_value == kcv6(MAC_KEY)


async def test_a_key_under_another_zmk_is_refused(switch):
    link, _ = switch
    answer = await link.ask(
        pack("0800", key_change("000009", zmk="1032547698BADCFEFEDCBA9876543210"), FIELDS, WIRE)
    )
    assert field(answer, "39") == "63"


async def test_the_next_key_is_taken_and_the_one_before_it_still_checks(switch):
    link, _responder = switch
    await link.ask(pack("0800", key_change("000001"), FIELDS, WIRE))
    nxt = "1032547698BADCFE0123456789ABCDEF"
    answer = await link.ask(signed("0800", key_change("000010", key=nxt)))
    assert field(answer, "39") == "00" and mac_holds(answer, key=nxt)
    # a payment still signed under the key before it, within the change
    late = await link.ask(signed("0200", {"4": "000000001000", "11": "000011"}))
    assert field(late, "39") == "00" and mac_holds(late, key=nxt)


async def test_a_mis_signed_answer_does_not_hold(hsm):
    cfg = switch_config(hsm)
    cfg["rules"].insert(
        1,
        {
            "when": {"de": {"4": {"eq": "000000009902"}}},
            "respond": {"echo": ["4", "11"], "set": {"39": "00"}, "mis_sign": True},
        },
    )
    responder = TcpResponder(cfg)
    port = await responder.start()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    link = Link(reader, writer)
    try:
        await link.ask(pack("0800", key_change("000001"), FIELDS, WIRE))
        answer = await link.ask(
            signed("0200", {"4": "000000009902", "11": "000012", "127.10": "123"})
        )
        assert field(answer, "39") == "00"
        assert not mac_holds(answer)
        good = await link.ask(signed("0200", {"4": "000000001000", "11": "000013"}))
        assert mac_holds(good)
    finally:
        writer.close()
        await responder.stop()


async def test_a_concurrent_link_answers_a_quick_request_behind_a_slow_one():
    responder = TcpResponder(
        {
            "host": "127.0.0.1",
            "port": 0,
            "framing": {"length_prefix_bytes": 2, "length_byte_order": "big"},
            "encoding": WIRE,
            "fields": FIELDS,
            "concurrent": True,
            "rules": [
                {
                    "when": {"de": {"4": {"eq": "000000009901"}}},
                    "respond": {"echo": ["11"], "delay_ms": 1500},
                }
            ],
            "default": {"echo": ["11"], "set": {"39": "00"}},
        }
    )
    port = await responder.start()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    link = Link(reader, writer)
    try:
        await link.send(pack("0200", {"4": "000000009901", "11": "000001"}, FIELDS, WIRE))
        quick = await link.ask(
            pack("0200", {"4": "000000001000", "11": "000002"}, FIELDS, WIRE), timeout=1
        )
        assert quick is not None and field(quick, "11") == "000002"
        slow = await link.read(timeout=3)
        assert slow is not None and field(slow, "11") == "000001"
    finally:
        writer.close()
        await responder.stop()


async def test_a_flow_sees_127s_subfields(hsm):
    flow = {
        "nodes": [
            {"id": "t", "kind": "trigger"},
            {
                "id": "r",
                "kind": "reply",
                "payload": {"echo": ["11"], "set": {"39": "00", "44": "${request.sub.127.10}"}},
            },
        ],
        "edges": [{"source": "t", "source_port": "out", "target": "r"}],
    }
    cfg = switch_config(hsm)
    cfg.pop("rules")
    responder = FlowResponder(cfg, flow)
    port = await responder.start()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    link = Link(reader, writer)
    try:
        await link.ask(pack("0800", key_change("000001"), FIELDS, WIRE))
        answer = await link.ask(
            signed("0200", {"4": "000000001000", "11": "000002", "127.10": "321"})
        )
        assert field(answer, "44") == "321"
    finally:
        writer.close()
        await responder.stop()


def test_a_key_exchange_needs_its_zmk():
    with pytest.raises(KeyExchangeError):
        resolve_key_exchange({"key_exchange": {"form": "tr31"}})
    with pytest.raises(KeyExchangeError):
        resolve_key_exchange({"key_exchange": {"zmk": ZMK_UNDER_LMK, "form": "pgp"}})
    assert resolve_key_exchange({"field": 64, "key": "00" * 16}) is None

"""Six-digit lengths and composite fields: Postilion's DE 127, with a bitmap
and subfields of its own, carried byte for byte."""

from __future__ import annotations

import copy

import pytest

from payprobe_common.iso8583 import ISO8583_1987, Iso8583DecodeError, pack, unpack

#: Postilion's private data, as jPOS's PostPackager lays it out: a six-digit
#: length, an eight-byte bitmap, then the subfields present.
FIELDS = copy.deepcopy(ISO8583_1987)
FIELDS["127"] = {
    "name": "Postilion private data",
    "len_type": "llllllvar",
    "length": 999999,
    "type": "b",
    "subfield_bitmap": "binary",
    "subfields": {
        "2": {"name": "Switch key", "len_type": "llvar", "length": 32, "type": "ans"},
        "10": {"name": "CVV2", "len_type": "fixed", "length": 3, "type": "n"},
        "22": {"name": "Structured data", "len_type": "lllllvar", "length": 99999, "type": "ans"},
        "25": {"name": "ICC data", "len_type": "llllvar", "length": 8000, "type": "b"},
    },
}
WIRE = {"bitmap": "binary", "binary": "raw"}


def test_a_six_digit_length_is_written_and_read():
    fields = {
        **FIELDS,
        "48": {"name": "x", "len_type": "llllllvar", "length": 999999, "type": "ans"},
    }
    wire = pack("0200", {"11": "000001", "48": "A" * 1234}, fields, WIRE)
    assert b"001234" + b"A" * 1234 in wire
    assert unpack(wire, fields, WIRE)["fields"]["48"]["value"] == "A" * 1234


def test_a_length_too_long_for_its_indicator_is_refused():
    fields = {**FIELDS, "48": {"name": "x", "len_type": "llvar", "length": 999, "type": "ans"}}
    with pytest.raises(ValueError, match="DE 48"):
        pack("0200", {"48": "A" * 100}, fields, WIRE)


def test_field_127_is_its_length_its_bitmap_then_its_subfields():
    wire = pack("0200", {"11": "000001", "127.10": "123", "127.22": "21534ThreeDS"}, FIELDS, WIRE)
    content = b"\x00\x40\x04\x00\x00\x00\x00\x00" + b"123" + b"00012" + b"21534ThreeDS"
    assert wire.endswith(b"%06d" % len(content) + content)


def test_field_127_reads_back_as_its_content_and_its_subfields():
    wire = pack(
        "0200",
        {"11": "000001", "127": {"10": "123", "22": "21534ThreeDS", "25": "9F2608AABBCCDD"}},
        FIELDS,
        WIRE,
    )
    entry = unpack(wire, FIELDS, WIRE)["fields"]["127"]
    assert entry["subfields"] == {
        "10": {"name": "CVV2", "value": "123"},
        "22": {"name": "Structured data", "value": "21534ThreeDS"},
        "25": {"name": "ICC data", "value": "9F2608AABBCCDD"},
    }
    # the content as hex packs back to the same bytes: a flow that forwards
    # the request's fields forwards 127 untouched
    again = pack("0200", {"11": "000001", "127": entry["value"]}, FIELDS, WIRE)
    assert again == wire


def test_a_field_after_127_is_read_where_127_ends():
    fields = {**FIELDS, "128": {"name": "MAC", "len_type": "lllvar", "length": 999, "type": "ans"}}
    wire = pack("0200", {"11": "000001", "127.10": "999", "128": "0123456789ABCDEF"}, fields, WIRE)
    parsed = unpack(wire, fields, WIRE)
    assert parsed["fields"]["128"]["value"] == "0123456789ABCDEF"
    assert parsed["trailing"] is None


def test_a_subfield_the_table_does_not_define_is_refused():
    with pytest.raises(KeyError):
        pack("0200", {"127.40": "X"}, FIELDS, WIRE)
    # an unknown subfield on the wire: bit 40 set in 127's bitmap
    content = bytes.fromhex("0000000001000000") + b"X"
    wire = pack("0200", {"11": "000001", "127": content.hex()}, FIELDS, WIRE)
    with pytest.raises(Iso8583DecodeError, match="127.40"):
        unpack(wire, FIELDS, WIRE)


def test_bytes_left_after_the_last_subfield_are_refused():
    content = bytes.fromhex("0040000000000000") + b"123" + b"extra"
    wire = pack("0200", {"11": "000001", "127": content.hex()}, FIELDS, WIRE)
    with pytest.raises(Iso8583DecodeError, match="left after"):
        unpack(wire, FIELDS, WIRE)


def test_127_given_whole_and_by_subfield_is_refused():
    with pytest.raises(ValueError, match="both"):
        pack("0200", {"127": "00", "127.10": "123"}, FIELDS, WIRE)

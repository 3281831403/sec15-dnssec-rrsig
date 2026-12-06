"""Public smoke tests for the RRSIG validation exercise."""

from __future__ import annotations

import pytest

from rrsigval import (
    ALGORITHMS,
    POLICIES,
    STAGES,
    covered_labels,
    find_key,
    parse_zone,
    profile,
    run_verify,
    serial_within,
    signer_covers,
)

ZONE = "dnssec.lab.example"
OWNER = "www.dnssec.lab.example"


def key(keytag=12345, algorithm=13, signer=ZONE):
    return {"keytag": keytag, "algorithm": algorithm, "signer": signer}


def signature(keytag=12345, algorithm=13, signer=ZONE, labels=4, covered="A",
              original_ttl=7200, inception=100, expiration=200, text="ab" * 16):
    return {
        "keytag": keytag,
        "algorithm": algorithm,
        "signer": signer,
        "labels": labels,
        "type_covered": covered,
        "original_ttl": original_ttl,
        "inception": inception,
        "expiration": expiration,
        "signature": text,
    }


def zone(rrset=None, keys=None, signatures=None, ttl=3600, name=ZONE):
    return {
        "zone": name,
        "ttl": ttl,
        "rrset": list([{"owner": OWNER, "type": "A"}] if rrset is None else rrset),
        "keys": list([key()] if keys is None else keys),
        "signatures": list([signature()] if signatures is None else signatures),
    }


def query(owner=OWNER, type="A", now=150, wildcard=False):
    return {"owner": owner, "type": type, "now": now, "wildcard": wildcard}


def test_zone_document_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["algorithms"] == list(ALGORITHMS)
    assert prof["policies"] == list(POLICIES)
    assert prof["modulus"] == 2 ** 32
    state = parse_zone(zone())
    assert state["zone"] == ZONE and state["ttl"] == 3600
    assert state["signatures"][0]["labels"] == 4
    for bad in (
        zone(ttl=86401),
        zone(rrset=[{"owner": OWNER, "type": "SPF"}]),
        zone(rrset=[{"owner": "www.other.test", "type": "A"}]),
        zone(signatures=[signature(labels=128)]),
        zone(signatures=[signature(text="AB" * 16)]),
        zone(signatures=[signature(text="a" * 15)]),
        zone(signatures=[]),
        zone(keys=[key(algorithm=7)]),
        zone(keys=[key(signer="other.test")]),
        dict(zone(), extra=1),
        dict(zone(), zone="DNSSEC.lab.example"),
    ):
        with pytest.raises(ValueError):
            parse_zone(bad)


def test_cover_needs_type_signer_and_labels():
    state = parse_zone(zone())
    first = state["signatures"][0]
    assert signer_covers(first["signer"], OWNER) is True
    assert signer_covers(OWNER, OWNER) is True
    assert signer_covers("dnssec.lab.test", OWNER) is False
    assert covered_labels(OWNER) == 4 and covered_labels(OWNER, True) == 3
    two = zone([{"owner": OWNER, "type": "A"}, {"owner": OWNER, "type": "TXT"}])
    assert run_verify(two, query(type="TXT"))["stage"] == "cover"
    assert run_verify(two, query(type="TXT"))["reason"] == "signer_not_covering"
    assert run_verify(zone(), query(owner="mail." + ZONE))["reason"] == "no_rrset"
    wrong_labels = zone(signatures=[signature(labels=3)])
    assert run_verify(wrong_labels, query())["reason"] == "signer_not_covering"
    wildcard = zone(signatures=[signature(labels=3)])
    assert run_verify(wildcard, query(wildcard=True))["state"] == "valid"
    assert run_verify(wildcard, query(wildcard=True))["labels"] == 3


def test_validity_uses_serial_arithmetic():
    assert serial_within(150, 100, 200) is True
    assert serial_within(100, 100, 200) is True
    assert serial_within(200, 100, 200) is False
    assert serial_within(99, 100, 200) is False
    wrap = 2 ** 32
    assert serial_within(wrap - 50, wrap - 100, 100) is True
    assert serial_within(50, wrap - 100, 100) is True
    assert serial_within(150, wrap - 100, 100) is False
    assert serial_within(0, 0, 2 ** 31) is False
    state = parse_zone(zone())
    assert run_verify(zone(), query(now=199))["state"] == "valid"
    assert run_verify(zone(), query(now=200))["stage"] == "validity"
    assert run_verify(zone(), query(now=200))["reason"] == "signature_expired"
    assert run_verify(zone(), query(now=99))["reason"] == "signature_expired"
    wrapped = zone(signatures=[signature(inception=wrap - 100, expiration=100)])
    assert run_verify(wrapped, query(now=wrap - 50))["state"] == "valid"
    assert run_verify(zone(signatures=[signature(inception=0, expiration=2 ** 31)]),
                      query(now=5))["stage"] == "validity"
    assert state["ttl"] == 3600


def test_keytag_must_match_algorithm():
    state = parse_zone(zone())
    first = state["signatures"][0]
    assert find_key(state, first)["algorithm"] == 13
    assert find_key(state, dict(first, algorithm=15)) is None
    mismatched = zone(signatures=[signature(algorithm=13)], keys=[key(algorithm=15)])
    assert find_key(parse_zone(mismatched), parse_zone(mismatched)["signatures"][0]) is None
    assert run_verify(mismatched, query())["stage"] == "keytag"
    assert run_verify(mismatched, query())["reason"] == "no_matching_key"
    assert find_key(state, dict(first, keytag=999)) is None
    assert find_key(state, dict(first, signer="a." + ZONE)) is None


def test_ttl_boundary_and_policy():
    equal = zone(signatures=[signature(original_ttl=3600)])
    out = run_verify(equal, query())
    assert out["state"] == "valid" and out["ttl"] == 3600
    short = run_verify(zone(signatures=[signature(original_ttl=3599)]), query())
    assert short["state"] == "rejected" and short["stage"] == "keytag"
    assert short["reason"] == "ttl_short"
    weak = zone(signatures=[signature(algorithm=8)], keys=[key(algorithm=8)])
    strict = run_verify(weak, query())
    assert strict["state"] == "rejected" and strict["stage"] == "emit"
    assert strict["reason"] == "weak_algorithm" and strict["stages"] == list(STAGES)
    assert strict["owner"] == "" and strict["type"] == "" and strict["keytag"] == -1
    assert strict["labels"] == -1 and strict["ttl"] == 0 and strict["policy"] == ""
    loose = run_verify(weak, query(), policy="loose")
    assert loose["state"] == "valid" and loose["reason"] == "weak_algorithm"
    assert loose["algorithm"] == 8 and loose["policy"] == "loose"
    with pytest.raises(ValueError):
        run_verify(zone(), query(), policy="open")
    with pytest.raises(ValueError):
        run_verify(zone(), dict(query(), type="SPF"))
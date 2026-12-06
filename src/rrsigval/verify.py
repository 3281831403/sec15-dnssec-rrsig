"""DNSSEC RRSIG field validation with serial-number validity windows."""

from __future__ import annotations

ERROR = "invalid rrsig request"
STAGES = ("document", "cover", "validity", "keytag", "emit")
POLICIES = ("strict", "loose")
DEFAULT_POLICY = "strict"
ALGORITHMS = (8, 13, 15)
STRONG = (13, 15)
TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT")
MAX_RRSET = 8
MAX_KEYS = 4
MAX_SIGNATURES = 4
MAX_TTL = 86400
MAX_LABELS = 127
MODULUS = 2 ** 32
HALF = 2 ** 31
MAX_HEX = 128
MIN_HEX = 16
MAX_DOMAIN = 255
MAX_DOMAIN_LABELS = 4
HEX = frozenset("0123456789abcdef")
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _domain(value):
    text = _text(value, MAX_DOMAIN)
    labels = text.split(".")
    if not 2 <= len(labels) <= MAX_DOMAIN_LABELS:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
    return text


def _hex(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not MIN_HEX <= len(value) <= MAX_HEX or len(value) % 2:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the stage order and the signature budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "algorithms": list(ALGORITHMS),
        "strong": list(STRONG),
        "types": list(TYPES),
        "max_ttl": MAX_TTL,
        "modulus": MODULUS,
    }


def parse_zone(document):
    """Validate one signed-zone document and freeze it."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"zone", "ttl", "rrset", "keys", "signatures"}:
        raise ValueError(ERROR)
    zone = _domain(document["zone"])
    ttl = _count(document["ttl"], 0, MAX_TTL)
    rrset = document["rrset"]
    if not isinstance(rrset, list) or not 1 <= len(rrset) <= MAX_RRSET:
        raise ValueError(ERROR)
    frozen_rrset = []
    for entry in rrset:
        if not isinstance(entry, dict) or set(entry) != {"owner", "type"}:
            raise ValueError(ERROR)
        owner = _domain(entry["owner"])
        if owner != zone and not owner.endswith("." + zone):
            raise ValueError(ERROR)
        if entry["type"] not in TYPES:
            raise ValueError(ERROR)
        frozen_rrset.append({"owner": owner, "type": entry["type"]})
    keys = document["keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= MAX_KEYS:
        raise ValueError(ERROR)
    frozen_keys = []
    for entry in keys:
        if not isinstance(entry, dict) or set(entry) != {"keytag", "algorithm", "signer"}:
            raise ValueError(ERROR)
        if entry["algorithm"] not in ALGORITHMS:
            raise ValueError(ERROR)
        signer = _domain(entry["signer"])
        if signer != zone and not signer.endswith("." + zone):
            raise ValueError(ERROR)
        frozen_keys.append(
            {
                "keytag": _count(entry["keytag"], 0, 65535),
                "algorithm": entry["algorithm"],
                "signer": signer,
            }
        )
    signatures = document["signatures"]
    if not isinstance(signatures, list) or not 1 <= len(signatures) <= MAX_SIGNATURES:
        raise ValueError(ERROR)
    frozen_signatures = []
    for entry in signatures:
        if not isinstance(entry, dict) or set(entry) != {
            "keytag",
            "algorithm",
            "signer",
            "labels",
            "type_covered",
            "original_ttl",
            "inception",
            "expiration",
            "signature",
        }:
            raise ValueError(ERROR)
        if entry["algorithm"] not in ALGORITHMS:
            raise ValueError(ERROR)
        if entry["type_covered"] not in TYPES:
            raise ValueError(ERROR)
        frozen_signatures.append(
            {
                "keytag": _count(entry["keytag"], 0, 65535),
                "algorithm": entry["algorithm"],
                "signer": _domain(entry["signer"]),
                "labels": _count(entry["labels"], 0, MAX_LABELS),
                "type_covered": entry["type_covered"],
                "original_ttl": _count(entry["original_ttl"], 0, MAX_TTL),
                "inception": _count(entry["inception"], 0, MODULUS - 1),
                "expiration": _count(entry["expiration"], 0, MODULUS - 1),
                "signature": _hex(entry["signature"]),
            }
        )
    return {
        "zone": zone,
        "ttl": ttl,
        "rrset": frozen_rrset,
        "keys": frozen_keys,
        "signatures": frozen_signatures,
    }


def covered_labels(owner, wildcard=False):
    """Count the labels a signature must cover for one owner name."""
    count = len(owner.split("."))
    if wildcard:
        count -= 1
    return count


def serial_within(now, inception, expiration):
    """Report whether one serial instant sits inside [inception, expiration)."""
    span = (expiration - inception) % MODULUS
    if span == 0 or span >= HALF:
        return False
    return (now - inception) % MODULUS < span


def signer_covers(signer, owner):
    """Report whether the signer name is an ancestor of the owner name."""
    return signer == owner or owner.endswith("." + signer)


def find_key(state, signature):
    """Return the key matching one signature, or None."""
    for key in state["keys"]:
        if (
            key["keytag"] == signature["keytag"]
            and key["algorithm"] == signature["algorithm"]
            and key["signer"] == signature["signer"]
        ):
            return dict(key)
    return None


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "owner": "",
        "type": "",
        "keytag": -1,
        "algorithm": 0,
        "labels": -1,
        "ttl": 0,
        "policy": "",
    }


def run_verify(document, request, policy=DEFAULT_POLICY):
    """Walk document, cover, validity, keytag and emit for one query."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        state = parse_zone(document)
    except (ValueError, TypeError):
        return _reject("document", "zone_document")
    if not isinstance(request, dict):
        raise ValueError(ERROR)
    if set(request) != {"owner", "type", "now", "wildcard"}:
        raise ValueError(ERROR)
    owner = _domain(request["owner"])
    if request["type"] not in TYPES:
        raise ValueError(ERROR)
    now = _count(request["now"], 0, MODULUS - 1)
    wildcard = request["wildcard"]
    if not isinstance(wildcard, bool):
        raise ValueError(ERROR)
    matches = [item for item in state["rrset"] if item["owner"] == owner]
    if not matches:
        return _reject("document", "no_rrset")
    wanted = [item for item in state["rrset"] if item["owner"] == owner and item["type"] == request["type"]]
    if not wanted:
        return _reject("cover", "type_not_covered")
    chosen = None
    for signature in state["signatures"]:
        if signature["type_covered"] != request["type"]:
            continue
        if not signer_covers(signature["signer"], owner):
            continue
        if signature["labels"] != covered_labels(owner, wildcard):
            continue
        chosen = signature
        break
    if chosen is None:
        return _reject("cover", "signer_not_covering")
    if not serial_within(now, chosen["inception"], chosen["expiration"]):
        return _reject("validity", "signature_expired")
    key = find_key(state, chosen)
    if key is None:
        return _reject("keytag", "no_matching_key")
    if chosen["original_ttl"] < state["ttl"]:
        return _reject("keytag", "ttl_short")
    if policy == "strict" and chosen["algorithm"] not in STRONG:
        return _reject("emit", "weak_algorithm")
    return {
        "state": "valid",
        "stage": "emit",
        "reason": "weak_algorithm" if chosen["algorithm"] not in STRONG else "",
        "stages": list(STAGES),
        "owner": owner,
        "type": request["type"],
        "keytag": key["keytag"],
        "algorithm": chosen["algorithm"],
        "labels": chosen["labels"],
        "ttl": min(state["ttl"], chosen["original_ttl"]),
        "policy": policy,
    }
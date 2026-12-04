"""Permissions Policy headers and frame delegation.

A document carries one or more header strings and a request naming the feature,
the document origin and the frame origin.  Each header is a comma separated list
of items; an item names a feature and a parenthesised allowlist holding the star
token, the self token, the src token or a quoted origin.

Inspection walks parse, header, canonical, policy, decide and settle.  The first
refusing stage ends the walk and a refused document reports no digest.
"""

from __future__ import annotations

import hashlib
import json
from urllib.parse import urlsplit

ERROR = "invalid permissions policy"

STAGES = ["parse", "header", "canonical", "policy", "decide", "settle"]

NAME_CHARS = "abcdefghijklmnopqrstuvwxyz-"
HOST_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789.-"
SCHEMES = ("http", "https")
DEFAULT_SELF = ("camera", "geolocation")
MAX_HEADERS = 4
MAX_ITEMS = 16
MAX_ALLOWLIST = 16

PROFILES = {
    "strict": {"max_headers": 1, "max_items": 4, "max_allowlist": 4, "allow_wildcard": False},
    "balanced": {"max_headers": 2, "max_items": 8, "max_allowlist": 8, "allow_wildcard": True},
    "lab": {"max_headers": 4, "max_items": 16, "max_allowlist": 16, "allow_wildcard": True},
}
DEFAULT_PROFILE = "strict"


def policy_caps(profile=DEFAULT_PROFILE):
    """Return the caps that a document inspected under this profile obeys."""
    if profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[profile]
    return {
        "profile": profile,
        "max_headers": entry["max_headers"],
        "max_items": entry["max_items"],
        "max_allowlist": entry["max_allowlist"],
        "allow_wildcard": entry["allow_wildcard"],
    }


def _pairs(pairs):
    table = {}
    for key, value in pairs:
        if key in table:
            raise ValueError(ERROR)
        table[key] = value
    return table


def parse_document(document):
    """Read the JSON document that carries headers and the request."""
    if isinstance(document, (bytes, bytearray)):
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(document)
    try:
        raw = json.loads(text, object_pairs_hook=_pairs)
    except (json.JSONDecodeError, TypeError) as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(raw, dict) or tuple(sorted(raw)) != ("headers", "request"):
        raise ValueError(ERROR)
    headers = raw["headers"]
    if not isinstance(headers, list) or not headers:
        raise ValueError(ERROR)
    if not all(isinstance(item, str) for item in headers):
        raise ValueError(ERROR)
    request = raw["request"]
    if not isinstance(request, dict) or tuple(sorted(request)) != (
        "document_origin",
        "feature",
        "frame_origin",
    ):
        raise ValueError(ERROR)
    feature = request["feature"]
    if not isinstance(feature, str) or not 1 <= len(feature) <= 32:
        raise ValueError(ERROR)
    if any(ch not in NAME_CHARS for ch in feature):
        raise ValueError(ERROR)
    for field in ("document_origin", "frame_origin"):
        if not isinstance(request[field], str):
            raise ValueError(ERROR)
    return {
        "headers": list(headers),
        "request": {
            "feature": feature,
            "document_origin": request["document_origin"],
            "frame_origin": request["frame_origin"],
        },
    }


def canonical_origin(value):
    """Reduce an origin to scheme, host and an explicit port."""
    raw = str(value).strip()
    if not 1 <= len(raw) <= 128:
        raise ValueError(ERROR)
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    if parts.scheme not in SCHEMES:
        raise ValueError(ERROR)
    if parts.username or parts.password:
        raise ValueError(ERROR)
    if parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ValueError(ERROR)
    host = (parts.hostname or "").lower()
    if not host or any(ch not in HOST_CHARS for ch in host):
        raise ValueError(ERROR)
    if host.startswith(".") or host.endswith(".") or ".." in host:
        raise ValueError(ERROR)
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(ERROR)
    default = 80 if parts.scheme == "http" else 443
    suffix = "" if port is None or port == default else ":" + str(port)
    return parts.scheme + "://" + host + suffix


def parse_header(text):
    """Split one header into features and their allowlists."""
    raw = str(text).strip()
    if not raw or len(raw) > 2048:
        raise ValueError(ERROR)
    items = []
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            raise ValueError(ERROR)
        name, separator, rest = chunk.partition("=")
        name = name.strip()
        if not separator or not name or any(ch not in NAME_CHARS for ch in name):
            raise ValueError(ERROR)
        rest = rest.strip()
        if rest.startswith("("):
            if not rest.endswith(")"):
                raise ValueError(ERROR)
            body = rest[1:-1].strip()
            tokens = body.split() if body else []
        else:
            tokens = rest.split()
            if len(tokens) != 1:
                raise ValueError(ERROR)
        allowlist = []
        for token in tokens:
            if token in ("*", "self", "src"):
                allowlist.append(token)
            elif len(token) > 2 and token.startswith('"') and token.endswith('"'):
                allowlist.append(token[1:-1])
            else:
                raise ValueError(ERROR)
        items.append({"feature": name, "allowlist": allowlist})
    return items


def canonical_policy(record):
    """Fold each header, then intersect the headers feature by feature.

    Within one header the first item for a feature wins and later items are
    dropped.  Across headers every shared feature is intersected: the star
    intersects a concrete list to that list, and an empty allowlist intersects
    anything to nothing.
    """
    tables = []
    for text in record["headers"]:
        table = {}
        for item in parse_header(text):
            name = item["feature"]
            if name in table:
                continue
            entry = {"all": False, "self": False, "origins": []}
            origins = set()
            for token in item["allowlist"]:
                if token == "*":
                    entry["all"] = True
                elif token in ("self", "src"):
                    entry["self"] = True
                else:
                    origins.add(canonical_origin(token))
            if entry["all"]:
                entry["self"] = False
                origins = set()
            entry["origins"] = sorted(origins)
            table[name] = entry
        tables.append(table)
    names = sorted({name for table in tables for name in table})
    features = {}
    for name in names:
        merged = None
        for table in tables:
            entry = table.get(name)
            if entry is None:
                continue
            if merged is None:
                merged = {"all": entry["all"], "self": entry["self"],
                          "origins": list(entry["origins"])}
                continue
            if entry["all"]:
                continue
            if merged["all"]:
                merged = {"all": False, "self": entry["self"],
                          "origins": list(entry["origins"])}
                continue
            merged = {
                "all": False,
                "self": merged["self"] and entry["self"],
                "origins": sorted(set(merged["origins"]) & set(entry["origins"])),
            }
        features[name] = merged
    return {"features": features}


def decide(policy, request, profile=DEFAULT_PROFILE):
    """A frame may use the feature when the allowlist covers its origin."""
    policy_caps(profile)
    feature = request["feature"]
    entry = policy["features"].get(feature)
    if entry is None:
        entry = {
            "all": False,
            "self": feature in DEFAULT_SELF,
            "origins": [],
        }
    frame = canonical_origin(request["frame_origin"])
    document = canonical_origin(request["document_origin"])
    if entry["all"]:
        return {"allowed": True, "reason": "all", "feature": feature}
    if entry["self"] and frame == document:
        return {"allowed": True, "reason": "self", "feature": feature}
    if frame in entry["origins"]:
        return {"allowed": True, "reason": "origin", "feature": feature}
    return {"allowed": False, "reason": "denied", "feature": feature}


def policy_digest(policy):
    """A stable fingerprint of the merged policy."""
    payload = json.dumps(
        {
            "features": [
                {
                    "feature": name,
                    "all": entry["all"],
                    "self": entry["self"],
                    "origins": entry["origins"],
                }
                for name, entry in sorted(policy["features"].items())
            ]
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def inspect_policy(document, profile=DEFAULT_PROFILE):
    """Run the six stage walk and report the first refusing stage."""
    caps = policy_caps(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "profile": profile,
        "policy": None,
        "decision": None,
        "digest": None,
    }
    attempted = ["parse"]
    try:
        bundle = parse_document(document)
    except ValueError:
        result.update(reason="malformed_document", stages=list(attempted))
        return result
    result["stage"] = "header"
    attempted.append("header")
    try:
        for text in bundle["headers"]:
            parse_header(text)
    except ValueError:
        result.update(reason="malformed_header", stages=list(attempted))
        return result
    result["stage"] = "canonical"
    attempted.append("canonical")
    try:
        policy = canonical_policy(bundle)
    except ValueError:
        result.update(reason="noncanonical_policy", stages=list(attempted))
        return result
    result["stage"] = "policy"
    attempted.append("policy")
    if len(bundle["headers"]) > caps["max_headers"]:
        result.update(reason="too_many_headers", stages=list(attempted))
        return result
    for text in bundle["headers"]:
        items = parse_header(text)
        if len(items) > caps["max_items"]:
            result.update(reason="too_many_items", stages=list(attempted))
            return result
        for item in items:
            if len(item["allowlist"]) > caps["max_allowlist"]:
                result.update(reason="oversized_allowlist", stages=list(attempted))
                return result
            if "*" in item["allowlist"] and not caps["allow_wildcard"]:
                result.update(reason="wildcard_refused", stages=list(attempted))
                return result
    result["stage"] = "decide"
    attempted.append("decide")
    try:
        decision = decide(policy, bundle["request"], profile)
    except ValueError:
        result.update(reason="noncanonical_request", stages=list(attempted))
        return result
    if not decision["allowed"]:
        result.update(reason="blocked", stages=list(attempted))
        return result
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="allowed",
        reason="",
        stages=list(attempted),
        policy=policy,
        decision=decision,
        digest=policy_digest(policy),
    )
    return result
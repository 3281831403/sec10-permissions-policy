"""Public smoke tests for Permissions Policy headers."""

from __future__ import annotations

import json

import pytest

from permpolicy import (
    STAGES,
    canonical_origin,
    canonical_policy,
    decide,
    inspect_policy,
    parse_document,
    parse_header,
    policy_caps,
    policy_digest,
)

DOC = "https://app.example"
FRAME = "https://frame.example"


def document(headers, feature="geolocation", own=DOC, frame=DOC):
    return json.dumps(
        {
            "headers": list(headers),
            "request": {
                "feature": feature,
                "document_origin": own,
                "frame_origin": frame,
            },
        },
        sort_keys=True,
    )


def policy_of(*headers):
    return canonical_policy(parse_document(document(headers)))


def request_of(feature="geolocation", own=DOC, frame=None):
    return parse_document(document(["geolocation=()"], feature, own, frame or own))["request"]


def test_caps_follow_the_profile() -> None:
    strict = policy_caps()
    assert strict["profile"] == "strict"
    assert (strict["max_headers"], strict["max_items"], strict["max_allowlist"]) == (1, 4, 4)
    assert strict["allow_wildcard"] is False
    balanced = policy_caps("balanced")
    assert (balanced["max_headers"], balanced["max_items"]) == (2, 8)
    assert balanced["allow_wildcard"] is True
    lab = policy_caps("lab")
    assert lab["max_allowlist"] == 16
    for bad in ("STRICT", "", "mesh"):
        with pytest.raises(ValueError):
            policy_caps(bad)


def test_document_and_header_shapes_are_checked() -> None:
    parsed = parse_document(document(["geolocation=(self)"]))
    assert parsed["request"]["feature"] == "geolocation"
    assert parsed["headers"] == ["geolocation=(self)"]
    duplicate = (
        '{"headers": ["geolocation=(self)"], "headers": ["camera=()"],'
        ' "request": {"feature": "geolocation", "document_origin": "https://a.example",'
        ' "frame_origin": "https://b.example"}}'
    )
    with pytest.raises(ValueError):
        parse_document(duplicate)
    for bad in (
        '{"headers": []}',
        '{"headers": ["geolocation=(self)"], "request": {"feature": "geolocation"}}',
        document(["camera=(self)"], feature="Geolocation"),
        document(["camera=(self)"], feature=""),
        '"text"',
    ):
        with pytest.raises(ValueError):
            parse_document(bad)
    for bad in (
        "geolocation",
        "geolocation self",
        "geolocation=(self",
        "geolocation=(self))",
        "geolocation=(https://a.example)",
        "=(self)",
        "geolocation=() , ",
    ):
        with pytest.raises(ValueError):
            parse_header(bad)
    assert parse_header("geolocation=(self \"https://a.example\")") == [
        {"feature": "geolocation", "allowlist": ["self", "https://a.example"]}
    ]
    with pytest.raises(ValueError):
        canonical_policy(parse_document(document(['geolocation=("ftp://a.example")'])))


def test_canonical_policy_normalises_origins_and_tokens() -> None:
    assert canonical_origin("HTTPS://Frame.Example:443/") == "https://frame.example"
    assert canonical_origin("http://frame.example:80") == "http://frame.example"
    assert canonical_origin("https://frame.example:8443") == "https://frame.example:8443"
    for bad in ("ftp://frame.example", "https://frame.example/x", "https://", "frame.example"):
        with pytest.raises(ValueError):
            canonical_origin(bad)
    self_policy = policy_of("geolocation=(self)")
    assert self_policy["features"]["geolocation"]["self"] is True
    assert self_policy["features"]["geolocation"]["origins"] == []
    wildcard = policy_of("geolocation=*")
    assert wildcard["features"]["geolocation"]["all"] is True
    assert wildcard["features"]["geolocation"]["origins"] == []
    empty = policy_of("camera=()")
    assert empty["features"]["camera"] == {"all": False, "self": False, "origins": []}
    twice = policy_of("camera=(self), camera=*")
    assert twice["features"]["camera"]["self"] is True
    assert twice["features"]["camera"]["all"] is False
    mixed = policy_of('geolocation=("HTTPS://Frame.Example:443" self)')
    assert mixed["features"]["geolocation"]["origins"] == ["https://frame.example"]
    assert mixed["features"]["geolocation"]["self"] is True


def test_headers_intersect_feature_by_feature() -> None:
    left = 'geolocation=("https://a.example" "https://b.example"), camera=(self)'
    right = 'geolocation=("https://b.example" "https://c.example")'
    merged = policy_of(left, right)
    assert merged["features"]["geolocation"]["origins"] == ["https://b.example"]
    assert merged["features"]["geolocation"]["self"] is False
    assert merged["features"]["camera"] == {"all": False, "self": True, "origins": []}
    wider = policy_of("geolocation=*", 'geolocation=("https://b.example")')
    assert wider["features"]["geolocation"]["origins"] == ["https://b.example"]
    assert wider["features"]["geolocation"]["all"] is False


def test_decision_and_digest_follow_the_policy() -> None:
    allowed = inspect_policy(document(["geolocation=*"]), "balanced")
    assert allowed["state"] == "allowed"
    assert allowed["stages"] == STAGES
    assert allowed["decision"] == {"allowed": True, "reason": "all", "feature": "geolocation"}
    assert len(allowed["digest"]) == 64
    blocked = inspect_policy(document(["geolocation=()"]), "balanced")
    assert blocked["stage"] == "decide"
    assert blocked["reason"] == "blocked"
    assert blocked["stages"] == ["parse", "header", "canonical", "policy", "decide"]
    assert blocked["policy"] is None
    assert blocked["digest"] is None
    wildcard = inspect_policy(document(["geolocation=*"]))
    assert wildcard["stage"] == "policy"
    assert wildcard["reason"] == "wildcard_refused"
    self_policy = canonical_policy(parse_document(document(["geolocation=(self)"])))
    assert decide(self_policy, request_of())["allowed"] is True
    assert decide(self_policy, request_of(frame="https://other.example"))["allowed"] is False
    origins = canonical_policy(
        parse_document(document(['geolocation=("https://frame.example")']))
    )
    assert decide(origins, request_of(frame=FRAME))["reason"] == "origin"
    camera = canonical_policy(parse_document(document(['geolocation=("https://a.example")'])))
    assert decide(camera, request_of(feature="camera", own=FRAME, frame=FRAME))["allowed"] is True
    assert decide(camera, request_of(feature="microphone"))["allowed"] is False
    geo = canonical_policy(parse_document(document(["geolocation=(self)"])))
    cam = canonical_policy(parse_document(document(["camera=(self)"])))
    assert policy_digest(geo) != policy_digest(cam)
#!/usr/bin/env python3
"""Fill the test-vector appendix of draft-ayan-jose-parallel-hybrid-jws from
the QAuth vector file, so the two never differ.

Usage: python3 vectors-appendix.py <parallel-hybrid-jws.json> <draft.md>

The draft keeps three marked blocks, `<!-- begin vectors:NAME -->` to
`<!-- end vectors:NAME -->` for NAME in keys, hybrid-case and outcomes. The
script rewrites what lies between each pair and leaves the rest of the draft
as it is. The vector file is test-vectors/pqc/parallel-hybrid-jws.json in the
QAuth repository, written by `pnpm exec nx run core-crypto:vectors-export`.
"""
import base64
import hashlib
import json
import re
import sys

WIDTH = 64
SEED_PREFIX = "qauth test-vectors throwaway "
# The labels the QAuth generator hashes into each key's seed, by key ID.
LABELS = {
    "throwaway-test-parallel-hybrid-ed25519-1": "parallel-hybrid ed25519 key 1",
    "throwaway-test-parallel-hybrid-ml-dsa-65-1": "parallel-hybrid ml-dsa-65 key 1",
    "throwaway-test-parallel-hybrid-ml-dsa-65-2": "parallel-hybrid ml-dsa-65 key 2",
}
REASON_STEP = {
    "classical": 1, "pqc-required": 2, "version": 3, "algorithm": 4,
    "signature-missing": 5, "transport-alg": 6, "key": 7, "pqc-signature": 8,
}


def wrap(value, indent="  "):
    return "\n".join(indent + value[i:i + WIDTH] for i in range(0, len(value), WIDTH))


def decode(segment):
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def keys_block(cases):
    seen = {}
    for case in cases:
        for key in case["input"]["jwks"]["keys"]:
            seen.setdefault(key["kid"], key)
    out = []
    for kid, key in seen.items():
        label = SEED_PREFIX + LABELS[kid]
        seed = hashlib.sha256(label.encode("ascii")).hexdigest()
        lines = [f"kid:   {kid}"]
        if key["kty"] == "OKP":
            lines.append(f"kty:   OKP, crv: {key['crv']}, alg: {key['alg']}")
        else:
            lines.append(f"kty:   AKP, alg: {key['alg']}")
        lines += ["label:", "  " + label, "seed (hexadecimal):", wrap(seed)]
        member = "x" if key["kty"] == "OKP" else "pub"
        lines += [f"{member}:", wrap(key[member])]
        out.append("~~~\n" + "\n".join(lines) + "\n~~~")
    return "\n\n".join(out)


def hybrid_block(cases):
    case = next(c for c in cases if c["id"] == "hybrid")
    data = case["input"]
    header, payload, _ = data["token"].split(".")
    return "\n\n".join([
        "JWS Protected Header, decoded:",
        "~~~ json\n" + json.dumps(decode(header), indent=2) + "\n~~~",
        "JWS Payload, decoded:",
        "~~~ json\n" + json.dumps(decode(payload), indent=2) + "\n~~~",
        "The JWS, in the JWS Compact Serialization:",
        "~~~\n" + wrap(data["token"], "") + "\n~~~",
        f"The detached signature, {len(data['pqc_signature'])} characters:",
        "~~~\n" + wrap(data["pqc_signature"], "") + "\n~~~",
        f"Reported algorithm: `{data['pqc_alg']}`. Time of verification: "
        f"{data['now']} (seconds since the epoch). Policy: a post-quantum "
        f"signature is {'required' if data['require_pqc'] else 'not required'}. "
        f"JWK Set: the Ed25519 key and the first ML-DSA-65 key. Outcome: valid.",
    ])


def outcomes_block(cases):
    out = []
    for case in cases:
        data, expected = case["input"], case["expected"]
        outcome = ("valid" if expected["valid"]
                   else f"reject at step {REASON_STEP[expected['reason']]}, `{expected['reason']}`")
        facts = [
            "detached signature" if data.get("pqc_signature") else "no detached signature",
            "policy requires a post-quantum signature" if data["require_pqc"]
            else "policy does not require one",
        ]
        note = re.sub(r"\s*\(#\d+\)", "", case["notes"])
        out.append(f"`{case['id']}`:\n: {outcome} ({', '.join(facts)}). {note}")
    return "\n\n".join(out)


def main():
    vectors_path, draft_path = sys.argv[1], sys.argv[2]
    cases = json.load(open(vectors_path, encoding="utf-8"))["cases"]
    draft = open(draft_path, encoding="utf-8").read()
    blocks = {"keys": keys_block(cases), "hybrid-case": hybrid_block(cases),
              "outcomes": outcomes_block(cases)}
    for name, body in blocks.items():
        pattern = re.compile(
            rf"(<!-- begin vectors:{name} -->\n).*?(<!-- end vectors:{name} -->)", re.S)
        draft, count = pattern.subn(lambda m: m.group(1) + "\n" + body + "\n\n" + m.group(2), draft)
        if count != 1:
            raise SystemExit(f"marker vectors:{name} not found exactly once in {draft_path}")
    open(draft_path, "w", encoding="utf-8").write(draft)


if __name__ == "__main__":
    main()

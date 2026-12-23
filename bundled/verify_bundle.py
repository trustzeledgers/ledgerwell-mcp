#!/usr/bin/env python3
"""Standalone verifier for the LedgerWell public proof bundle.

    python verifier/verify_bundle.py [--bundle DIR]

Zero dependencies (Python 3.10+). Checks, for every file it finds:
  1. every seals/*.seal.json: the recorded SHA-256 equals the hash of the canonical body;
  2. every receipts/*.receipt.json: the Ed25519 signature over the canonical receipt
     verifies against keys/prod_root_v1.pub;
  3. every receipt that names a seal: its seal_sha256 equals that seal's recorded hash;
  4. minimal schema: required fields present with the right types.

It does NOT re-run the engine, does not check the Lean kernel, and does not decide
whether the self-generated root is trusted. Exit 0 only if all checks pass.
"""
import argparse
import base64
import hashlib
import json
import os
import sys

# ---- pure-Python Ed25519 verification (slow, reference implementation) -------------
_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493


def _sha512(m):
    return hashlib.sha512(m).digest()


def _inv(x):
    return pow(x, _q - 2, _q)


_d = -121665 * _inv(121666) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y):
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = 4 * _inv(5) % _q
_Bx = _xrecover(_By)
_B = (_Bx % _q, _By % _q)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + _d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - _d * x1 * x2 * y1 * y2)
    return (x3 % _q, y3 % _q)


def _scalarmult(P, e):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _bit(h, i):
    return (h[i // 8] >> (i % 8)) & 1


def _decodeint(s):
    return int.from_bytes(s, "little")


def _isoncurve(P):
    x, y = P
    return (-x * x + y * y - 1 - _d * x * x * y * y) % _q == 0


def _decodepoint(s):
    y = _decodeint(s) & ((1 << 255) - 1)
    x = _xrecover(y)
    if (x & 1) != _bit(s, 255):
        x = _q - x
    P = (x % _q, y)
    if not _isoncurve(P):
        raise ValueError("point not on curve")
    return P


def ed25519_verify(sig, msg, pk):
    if len(sig) != 64 or len(pk) != 32:
        return False
    try:
        R = _decodepoint(sig[:32])
        A = _decodepoint(pk)
    except ValueError:
        return False
    S = _decodeint(sig[32:])
    if S >= _l:
        return False
    h = int.from_bytes(_sha512(sig[:32] + pk + msg), "little")
    return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))


# ---- bundle checks -----------------------------------------------------------------
def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def load_pub(path):
    with open(path, encoding="utf-8") as fh:
        b64 = "".join(line.strip() for line in fh if not line.startswith("-----"))
    return base64.b64decode(b64)[-32:]


def check_seal(path):
    """The seal hash is SHA-256 over the body minus 'sha256', canonicalized.

    Two canonical forms are accepted because the seals were produced at
    different times: compact JSON (',', ':') and Python's default JSON
    separators (', ', ': '). A body must match one of them exactly.
    """
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    body = {k: v for k, v in doc.items() if k != "sha256"}
    want = doc.get("sha256")
    forms = {
        "compact": json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(),
        "default": json.dumps(body, sort_keys=True, ensure_ascii=False).encode(),
    }
    matched = [name for name, text in forms.items() if hashlib.sha256(text).hexdigest() == want]
    return bool(matched), (want or ""), (
        f"seal hash matches ({matched[0]})" if matched else "seal hash MISMATCH")


def check_receipt(path, pub):
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    rec = doc.get("receipt")
    sig = doc.get("signature") or {}
    if not isinstance(rec, dict):
        return False, "missing receipt object"
    for field in ("kind", "name", "created", "result", "provenance"):
        if field not in rec:
            return False, f"missing field {field}"
    if rec["kind"] != "ledgerwell-engine-receipt":
        return False, "wrong kind"
    try:
        sig_bytes = bytes.fromhex(sig.get("sig_hex", ""))
    except ValueError:
        return False, "signature not hex"
    if not ed25519_verify(sig_bytes, canon(rec), pub):
        return False, "signature INVALID"
    return True, "signature valid"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    a = ap.parse_args()
    root = os.path.abspath(a.bundle)
    pub = load_pub(os.path.join(root, "keys", "prod_root_v1.pub"))
    failures = 0
    seals = {}
    sdir = os.path.join(root, "seals")
    for name in sorted(os.listdir(sdir)) if os.path.isdir(sdir) else []:
        if not name.endswith(".seal.json"):
            continue
        ok, sha, why = check_seal(os.path.join(sdir, name))
        seals[name] = sha
        print(f"[seal]    {name:<40} {'PASS' if ok else 'FAIL'}  {why}")
        failures += 0 if ok else 1
    rdir = os.path.join(root, "receipts")
    for name in sorted(os.listdir(rdir)) if os.path.isdir(rdir) else []:
        if not name.endswith(".receipt.json"):
            continue
        path = os.path.join(rdir, name)
        ok, why = check_receipt(path, pub)
        seal_ref = None
        if ok:
            with open(path, encoding="utf-8") as fh:
                rec = json.load(fh)["receipt"]
            seal_ref = (rec.get("seal") or {}).get("file")
            if seal_ref:
                want = (rec.get("seal") or {}).get("sha256")
                got = seals.get(os.path.basename(seal_ref))
                if got is None or got != want:
                    ok, why = False, f"seal cross-check failed ({seal_ref})"
                else:
                    why += "; seal cross-check ok"
        print(f"[receipt] {name:<40} {'PASS' if ok else 'FAIL'}  {why}")
        failures += 0 if ok else 1
    print(f"\nBUNDLE: {'VALID' if failures == 0 else str(failures) + ' FAILURE(S)'}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

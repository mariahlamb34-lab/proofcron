"""Pure-Python BIP-340 Schnorr signatures over secp256k1 (zero external dependencies)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

# secp256k1 domain parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

KEY_SCHEMA = "proofcron.key.v1"
SCHEME_NAME = "bip340-schnorr-secp256k1"

_TAG_CACHE: dict[str, bytes] = {}


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_digest = _TAG_CACHE.get(tag)
    if tag_digest is None:
        tag_digest = hashlib.sha256(tag.encode("utf-8")).digest()
        _TAG_CACHE[tag] = tag_digest
    return hashlib.sha256(tag_digest + tag_digest + msg).digest()


def _jac_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    y1_sq = (y1 * y1) % P
    s = (4 * x1 * y1_sq) % P
    m = (3 * x1 * x1) % P  # a = 0 on secp256k1
    x3 = (m * m - 2 * s) % P
    y1_4 = (y1_sq * y1_sq) % P
    y3 = (m * (s - x3) - 8 * y1_4) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _jac_add(
    p1: tuple[int, int, int], p2: tuple[int, int, int]
) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1

    z1_sq = (z1 * z1) % P
    z2_sq = (z2 * z2) % P
    u1 = (x1 * z2_sq) % P
    u2 = (x2 * z1_sq) % P
    s1 = (y1 * z2 * z2_sq) % P
    s2 = (y2 * z1 * z1_sq) % P

    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(p1)

    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h_sq = (h * h) % P
    h_cu = (h * h_sq) % P
    u1_h_sq = (u1 * h_sq) % P

    x3 = (r * r - h_cu - 2 * u1_h_sq) % P
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % P
    z3 = (h * z1 * z2) % P
    return (x3, y3, z3)


def _to_affine(pt: tuple[int, int, int]) -> tuple[int, int] | None:
    x, y, z = pt
    if z == 0:
        return None
    z_inv = pow(z, P - 2, P)
    z_inv2 = (z_inv * z_inv) % P
    z_inv3 = (z_inv2 * z_inv) % P
    return ((x * z_inv2) % P, (y * z_inv3) % P)


def _point_mul(pt_affine: tuple[int, int], scalar: int) -> tuple[int, int] | None:
    k = scalar % N
    if k == 0:
        return None
    res = (0, 1, 0)
    addend = (pt_affine[0], pt_affine[1], 1)
    while k > 0:
        if k & 1:
            res = _jac_add(res, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _to_affine(res)


def _point_add_affine(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    return _to_affine(_jac_add((p1[0], p1[1], 1), (p2[0], p2[1], 1)))


def _has_even_y(pt: tuple[int, int]) -> bool:
    return (pt[1] & 1) == 0


def lift_x(x: int) -> tuple[int, int] | None:
    if x < 0 or x >= P:
        return None
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if (y * y) % P != c:
        return None
    return (x, y if (y & 1) == 0 else P - y)


def _xor_bytes(b0: bytes, b1: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(b0, b1))


def pubkey_from_privkey(seckey: bytes) -> bytes:
    if len(seckey) != 32:
        raise ValueError("Secret key must be exactly 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 <= N - 1):
        raise ValueError("Secret key scalar out of secp256k1 range [1, n-1]")
    pt = _point_mul((GX, GY), d0)
    if pt is None:
        raise ValueError("Derived public key is point at infinity")
    return pt[0].to_bytes(32, "big")


def schnorr_sign(msg: bytes, seckey: bytes, aux_rand: bytes | None = None) -> bytes:
    """Sign a 32-byte message digest using BIP-340 Schnorr."""
    if len(msg) != 32:
        raise ValueError("BIP-340 message must be a 32-byte digest")
    if len(seckey) != 32:
        raise ValueError("BIP-340 secret key must be 32 bytes")
    aux = secrets.token_bytes(32) if aux_rand is None else aux_rand
    if len(aux) != 32:
        raise ValueError("BIP-340 aux_rand must be 32 bytes")

    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 <= N - 1):
        raise ValueError("Secret key scalar out of range")

    pt_p = _point_mul((GX, GY), d0)
    if pt_p is None:
        raise ValueError("Public key at infinity")

    d = d0 if _has_even_y(pt_p) else N - d0
    px_bytes = pt_p[0].to_bytes(32, "big")

    t = _xor_bytes(d.to_bytes(32, "big"), tagged_hash("BIP0340/aux", aux))
    rand = tagged_hash("BIP0340/nonce", t + px_bytes + msg)
    k0 = int.from_bytes(rand, "big") % N
    if k0 == 0:
        raise RuntimeError("Zero nonce derived during BIP-340 signing")

    pt_r = _point_mul((GX, GY), k0)
    if pt_r is None:
        raise RuntimeError("Nonce point at infinity")

    k = k0 if _has_even_y(pt_r) else N - k0
    rx_bytes = pt_r[0].to_bytes(32, "big")

    e = int.from_bytes(
        tagged_hash("BIP0340/challenge", rx_bytes + px_bytes + msg), "big"
    ) % N
    s = (k + e * d) % N
    sig = rx_bytes + s.to_bytes(32, "big")

    if not schnorr_verify(msg, px_bytes, sig):
        raise RuntimeError("Generated BIP-340 signature failed self-verification")
    return sig


def schnorr_verify(msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature against a 32-byte x-only pubkey and 32-byte msg."""
    if len(msg) != 32 or len(pubkey) != 32 or len(sig) != 64:
        return False
    pt_p = lift_x(int.from_bytes(pubkey, "big"))
    if pt_p is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    if r >= P:
        return False
    s = int.from_bytes(sig[32:], "big")
    if s >= N:
        return False

    e = int.from_bytes(
        tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg), "big"
    ) % N

    s_g = _point_mul((GX, GY), s)
    neg_e_p = _point_mul(pt_p, (N - e) % N)
    pt_r = _point_add_affine(s_g, neg_e_p)
    if pt_r is None or not _has_even_y(pt_r) or pt_r[0] != r:
        return False
    return True


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a cryptographically random (seckey_32b, pubkey_32b) BIP-340 keypair."""
    while True:
        sk = secrets.token_bytes(32)
        d0 = int.from_bytes(sk, "big")
        if 1 <= d0 <= N - 1:
            return (sk, pubkey_from_privkey(sk))


def save_keyfile(out_path: str | Path, force: bool = False) -> dict[str, Any]:
    """Generate and atomically write a 0600 BIP-340 keyfile; returns ONLY public metadata."""
    path = Path(out_path).expanduser().resolve()
    if path.exists() and not force:
        raise FileExistsError(f"Keyfile already exists (pass --force to overwrite): {path}")

    path.parent.mkdir(parents=True, exist_ok=True)
    sk, pk = generate_keypair()
    created_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    record = {
        "schema": KEY_SCHEMA,
        "algorithm": SCHEME_NAME,
        "pubkey": pk.hex(),
        "seckey": sk.hex(),
        "created_at": created_at,
    }
    payload = (json.dumps(record, indent=2) + "\n").encode("utf-8")

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

    return {
        "schema": KEY_SCHEMA,
        "algorithm": SCHEME_NAME,
        "key_file": str(path),
        "pubkey": pk.hex(),
        "created_at": created_at,
    }


def load_keyfile(key_path: str | Path) -> tuple[bytes, bytes]:
    """Load (seckey_bytes, pubkey_bytes) from a ProofCron JSON keyfile."""
    path = Path(key_path).expanduser().resolve()
    data = json.loads(path.read_text(encoding="utf-8"))
    raw_sk = data.get("seckey") or data.get("privkey") or data.get("privkey_hex")
    if not isinstance(raw_sk, str) or len(raw_sk) != 64:
        raise ValueError(f"Invalid BIP-340 keyfile at {path}: missing 64-hex secret scalar")
    sk = bytes.fromhex(raw_sk)
    derived_pk = pubkey_from_privkey(sk)
    declared_pk = data.get("pubkey") or data.get("pubkey_hex")
    if declared_pk and bytes.fromhex(declared_pk) != derived_pk:
        raise ValueError(f"Keyfile public key mismatch in {path}")
    return (sk, derived_pk)

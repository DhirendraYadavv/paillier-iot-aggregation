"""Paillier-based secure aggregation: sensor -> gateway -> cloud.

Plain mode: gateway multiplies ciphertexts mod n^2 and never holds a key.
Authenticated mode: each sensor adds an HMAC tag over (sensor_id, round, ciphertext)
using a key shared with the cloud only. The gateway forwards the individual
(ciphertext, tag) pairs along with the aggregate; the cloud verifies every tag,
recomputes the product, and compares it with the gateway's aggregate. This detects
Paillier malleability and replays at the cost of O(k) uplink instead of O(1).
"""
import hashlib
import hmac
from typing import Dict, List, Optional, Tuple

from phe import paillier
from phe.paillier import EncryptedNumber, PaillierPublicKey


def _tag(key: bytes, sensor_id: int, rnd: int, c: int, nbytes: int) -> bytes:
    msg = sensor_id.to_bytes(4, "big") + rnd.to_bytes(8, "big") + c.to_bytes(nbytes, "big")
    return hmac.new(key, msg, hashlib.sha256).digest()


class Sensor:
    def __init__(self, sensor_id: int, pub: PaillierPublicKey, mac_key: Optional[bytes] = None):
        self.id, self.pub, self.mac_key = sensor_id, pub, mac_key
        self._nbytes = (pub.nsquare.bit_length() + 7) // 8

    def report(self, reading: int, rnd: int) -> Tuple[int, Optional[bytes]]:
        """Encrypt a non-negative integer reading (scale floats beforehand)."""
        if not (0 <= reading < self.pub.n):
            raise ValueError("reading out of plaintext range")
        c = self.pub.encrypt(reading).ciphertext(be_secure=False)
        tag = _tag(self.mac_key, self.id, rnd, c, self._nbytes) if self.mac_key else None
        return c, tag


class Gateway:
    """Holds only the public key."""

    def __init__(self, pub: PaillierPublicKey):
        self.pub = pub

    def aggregate(self, cts: List[int]) -> int:
        agg = 1
        n2 = self.pub.nsquare
        for c in cts:
            agg = (agg * c) % n2
        return agg


class Cloud:
    def __init__(self, n_length: int = 2048):
        self.pub, self._priv = paillier.generate_paillier_keypair(n_length=n_length)
        self.mac_keys: Dict[int, bytes] = {}
        self._seen: set = set()
        self._nbytes = (self.pub.nsquare.bit_length() + 7) // 8

    def enroll(self, sensor_id: int, mac_key: bytes) -> None:
        self.mac_keys[sensor_id] = mac_key

    def decrypt_sum(self, c_agg: int) -> int:
        return self._priv.decrypt(EncryptedNumber(self.pub, c_agg))

    def verify_and_decrypt(self, rnd: int, c_agg: int,
                           items: Dict[int, Tuple[int, bytes]]) -> int:
        """items: sensor_id -> (ciphertext, tag). Raises on any inconsistency."""
        n2 = self.pub.nsquare
        prod = 1
        for sid, (c, tag) in items.items():
            key = self.mac_keys.get(sid)
            if key is None:
                raise ValueError(f"unknown sensor {sid}")
            if not hmac.compare_digest(tag, _tag(key, sid, rnd, c, self._nbytes)):
                raise ValueError(f"bad tag from sensor {sid}")
            if (sid, rnd) in self._seen:
                raise ValueError(f"replay from sensor {sid} round {rnd}")
            prod = (prod * c) % n2
        if prod != c_agg:
            raise ValueError("aggregate does not match authenticated inputs")
        for sid in items:
            self._seen.add((sid, rnd))
        return self.decrypt_sum(c_agg)

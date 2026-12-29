"""Post-Quantum Cryptography (PQC) Hybrid Secret Vault for DIAGRAMIN.

Implements NIST FIPS 203 (ML-KEM-768) + X25519 hybrid key encapsulation,
HKDF-SHA-384 domain-separated key derivation, AES-256-GCM authenticated
encryption, and FIPS 204 (ML-DSA-65) + Ed25519 composite envelope signing,
with automatic Tier-4 classical fallback (X25519 + Ed25519 + HKDF-SHA-384 +
AES-256-GCM) if the Python runtime lacks native ML-KEM/ML-DSA providers.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

HAS_PQC = False
mlkem = None
mldsa = None
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
    from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem

    # Runtime capability probe (ensures linked OpenSSL >= 3.5 supports ML-KEM/ML-DSA)
    _probe_sk = _mlkem.MLKEM768PrivateKey.generate()
    _probe_dsa = _mldsa.MLDSA65PrivateKey.generate()
    del _probe_sk, _probe_dsa
    mlkem = _mlkem
    mldsa = _mldsa
    HAS_PQC = True
except Exception:
    HAS_PQC = False


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.encode("ascii"))


def _atomic_write_bytes(target: Path, payload: bytes, mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp_path), str(target))
        os.chmod(str(target), mode)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


class PqcVault:
    """Hybrid X25519 + ML-KEM-768 + AES-256-GCM + ML-DSA-65 + Ed25519 local vault."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.keys_dir = self.base_dir / "keys"
        self.vault_path = self.base_dir / "vault.pqc.json"
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(str(self.keys_dir), 0o700)
        self._key_bundle_path = self.keys_dir / "master_identity.json"
        self._ensure_identity()

    @property
    def crypto_profile(self) -> dict[str, Any]:
        return {
            "pqc_hybrid_active": HAS_PQC,
            "kem_alg": "X25519+ML-KEM-768" if HAS_PQC else "X25519-ClassicalFallback",
            "sig_alg": "ML-DSA-65+Ed25519" if HAS_PQC else "Ed25519-ClassicalFallback",
            "aead_alg": "AES-256-GCM",
            "kdf_alg": "HKDF-SHA-384",
        }

    def _ensure_identity(self) -> dict[str, Any]:
        if self._key_bundle_path.exists():
            raw = json.loads(self._key_bundle_path.read_text(encoding="utf-8"))
            # Upgrade automatically if PQC became available and bundle lacks PQC keys
            if not (HAS_PQC and not raw.get("mlkem768_seed_or_raw")):
                return raw

        x_sk = x25519.X25519PrivateKey.generate()
        x_pk = x_sk.public_key()
        ed_sk = ed25519.Ed25519PrivateKey.generate()
        ed_pk = ed_sk.public_key()

        bundle: dict[str, Any] = {
            "v": 1,
            "created_at": int(time.time()),
            "x25519_sk": _b64e(
                x_sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
            ),
            "x25519_pk": _b64e(x_pk.public_bytes(Encoding.Raw, PublicFormat.Raw)),
            "ed25519_sk": _b64e(
                ed_sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
            ),
            "ed25519_pk": _b64e(ed_pk.public_bytes(Encoding.Raw, PublicFormat.Raw)),
        }

        if HAS_PQC and mlkem is not None and mldsa is not None:
            kem_sk = mlkem.MLKEM768PrivateKey.generate()
            kem_pk = kem_sk.public_key()
            dsa_sk = mldsa.MLDSA65PrivateKey.generate()
            dsa_pk = dsa_sk.public_key()
            bundle["mlkem768_seed_or_raw"] = _b64e(kem_sk.private_bytes_raw())
            bundle["mlkem768_pk"] = _b64e(kem_pk.public_bytes_raw())
            bundle["mldsa65_seed_or_raw"] = _b64e(dsa_sk.private_bytes_raw())
            bundle["mldsa65_pk"] = _b64e(dsa_pk.public_bytes_raw())

        _atomic_write_bytes(
            self._key_bundle_path,
            json.dumps(bundle, indent=2, sort_keys=True).encode("utf-8"),
            mode=0o600,
        )
        return bundle

    def seal_json(self, payload: dict[str, Any], context: str = "diagramin-vault") -> dict[str, Any]:
        """Encrypt and sign a JSON dictionary using hybrid X25519 + ML-KEM-768 + AES-256-GCM."""
        ident = self._ensure_identity()
        rec_x_pk = x25519.X25519PublicKey.from_public_bytes(_b64d(ident["x25519_pk"]))
        eph_x_sk = x25519.X25519PrivateKey.generate()
        eph_x_pk_bytes = eph_x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ss_ecdh = eph_x_sk.exchange(rec_x_pk)

        use_pqc = bool(HAS_PQC and mlkem is not None and mldsa is not None and ident.get("mlkem768_pk"))
        ct_pq = b""
        ss_pq = b""
        if use_pqc:
            rec_kem_pk = mlkem.MLKEM768PublicKey.from_public_bytes(_b64d(ident["mlkem768_pk"]))
            ss_pq, ct_pq = rec_kem_pk.encapsulate()

        salt = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        alg_label = (
            "X25519-MLKEM768-HKDF-SHA384-AES256GCM"
            if use_pqc
            else "X25519-HKDF-SHA384-AES256GCM"
        )
        sig_alg_label = "ML-DSA-65+Ed25519" if use_pqc else "Ed25519"

        header = {
            "v": 1,
            "alg": alg_label,
            "sig_alg": sig_alg_label,
            "ctx": context,
            "eph_x25519_pk": _b64e(eph_x_pk_bytes),
            "ct_pq": _b64e(ct_pq),
            "salt": _b64e(salt),
            "nonce": _b64e(nonce),
            "ts": int(time.time()),
        }
        aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        info = b"pqc-hybrid-v1|" + eph_x_pk_bytes + b"|" + ct_pq + b"|" + context.encode("utf-8")
        kek = HKDF(
            algorithm=hashes.SHA384(),
            length=32,
            salt=salt,
            info=info,
        ).derive(ss_ecdh + ss_pq)

        plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ciphertext = AESGCM(kek).encrypt(nonce, plaintext, aad)

        signing_input = hashlib.sha384(aad + b"|" + ciphertext).digest()
        ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(_b64d(ident["ed25519_sk"]))
        sig_ed = ed_sk.sign(signing_input)

        sig_pq = b""
        if use_pqc and mldsa is not None:
            dsa_sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(_b64d(ident["mldsa65_seed_or_raw"]))
            sig_pq = dsa_sk.sign(signing_input)

        return {
            "header": header,
            "ciphertext": _b64e(ciphertext),
            "sig_ed25519": _b64e(sig_ed),
            "sig_mldsa65": _b64e(sig_pq),
        }

    def open_json(self, envelope: dict[str, Any], expected_context: str = "diagramin-vault") -> dict[str, Any]:
        """Verify composite signatures and decrypt hybrid PQC envelope. Fails closed on tamper."""
        if not isinstance(envelope, dict) or "header" not in envelope or "ciphertext" not in envelope:
            raise ValueError("Malformed vault envelope")

        ident = self._ensure_identity()
        header = envelope["header"]
        if not isinstance(header, dict) or header.get("ctx") != expected_context:
            raise ValueError("Envelope context mismatch")

        alg = str(header.get("alg", ""))
        use_pqc = "MLKEM768" in alg
        if use_pqc and not (HAS_PQC and mlkem is not None and mldsa is not None):
            raise RuntimeError("PQC envelope requires ML-KEM-768/ML-DSA-65 support")

        aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ciphertext = _b64d(str(envelope["ciphertext"]))
        signing_input = hashlib.sha384(aad + b"|" + ciphertext).digest()

        # Verify Ed25519 signature first
        ed_pk = ed25519.Ed25519PublicKey.from_public_bytes(_b64d(ident["ed25519_pk"]))
        ed_pk.verify(_b64d(str(envelope.get("sig_ed25519", ""))), signing_input)

        # Verify ML-DSA-65 signature when envelope uses PQC
        if use_pqc and mldsa is not None:
            dsa_pk = mldsa.MLDSA65PublicKey.from_public_bytes(_b64d(ident["mldsa65_pk"]))
            dsa_pk.verify(_b64d(str(envelope.get("sig_mldsa65", ""))), signing_input)

        eph_x_pk_bytes = _b64d(str(header["eph_x25519_pk"]))
        eph_x_pk = x25519.X25519PublicKey.from_public_bytes(eph_x_pk_bytes)
        rec_x_sk = x25519.X25519PrivateKey.from_private_bytes(_b64d(ident["x25519_sk"]))
        ss_ecdh = rec_x_sk.exchange(eph_x_pk)

        ct_pq = _b64d(str(header.get("ct_pq", "")))
        ss_pq = b""
        if use_pqc and mlkem is not None:
            rec_kem_sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(
                _b64d(ident["mlkem768_seed_or_raw"])
            )
            ss_pq = rec_kem_sk.decapsulate(ct_pq)

        salt = _b64d(str(header["salt"]))
        nonce = _b64d(str(header["nonce"]))
        info = (
            b"pqc-hybrid-v1|"
            + eph_x_pk_bytes
            + b"|"
            + ct_pq
            + b"|"
            + expected_context.encode("utf-8")
        )
        kek = HKDF(
            algorithm=hashes.SHA384(),
            length=32,
            salt=salt,
            info=info,
        ).derive(ss_ecdh + ss_pq)

        plaintext = AESGCM(kek).decrypt(nonce, ciphertext, aad)
        result = json.loads(plaintext.decode("utf-8"))
        if not isinstance(result, dict):
            raise ValueError("Decrypted vault payload is not an object")
        return result

    def load_secrets(self) -> dict[str, Any]:
        for candidate in (self.vault_path, self.vault_path.with_suffix(".pqc.json.bak")):
            if candidate.exists():
                try:
                    env = json.loads(candidate.read_text(encoding="utf-8"))
                    return self.open_json(env)
                except Exception:
                    continue
        return {"github_pat": "", "use_local_gh_cli": True}

    def save_secrets(self, data: dict[str, Any]) -> None:
        envelope = self.seal_json(data)
        serialized = json.dumps(envelope, indent=2, sort_keys=True).encode("utf-8")
        _atomic_write_bytes(self.vault_path, serialized, mode=0o600)
        _atomic_write_bytes(
            self.vault_path.with_suffix(".pqc.json.bak"), serialized, mode=0o600
        )

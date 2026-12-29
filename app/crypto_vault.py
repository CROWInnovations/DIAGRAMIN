# Copyright 2026 CROW Innovations
# SPDX-License-Identifier: Apache-2.0
"""Post-Quantum Cryptography (PQC) CNSA 2.0 Hybrid Vault, DB Row HMAC & Attestation Signer.

Implements:
1. NIST FIPS 203 (ML-KEM-1024, with ML-KEM-768 backward-compatible decryption) + X25519
   hybrid key encapsulation -> HKDF-SHA-384 -> AES-256-GCM authenticated encryption.
2. NIST FIPS 204 (ML-DSA-87, with ML-DSA-65 backward-compatible verification) + Ed25519
   composite digital signatures for vault envelopes and Architecture/SBOM Attestation bundles.
3. Domain-separated HMAC-SHA-384 tamper-evident row authentication for SQLite records.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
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
HAS_CNSA2 = False
mlkem = None
mldsa = None
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
    from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem

    _probe_sk = _mlkem.MLKEM1024PrivateKey.generate()
    _probe_dsa = _mldsa.MLDSA87PrivateKey.generate()
    del _probe_sk, _probe_dsa
    mlkem = _mlkem
    mldsa = _mldsa
    HAS_PQC = True
    HAS_CNSA2 = True
except Exception:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
        from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem

        _probe_sk768 = _mlkem.MLKEM768PrivateKey.generate()
        _probe_dsa65 = _mldsa.MLDSA65PrivateKey.generate()
        del _probe_sk768, _probe_dsa65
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
    """Hybrid X25519 + ML-KEM-1024 + AES-256-GCM + ML-DSA-87 + Ed25519 local vault & signer."""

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
        kem = (
            "X25519+ML-KEM-1024"
            if HAS_CNSA2
            else ("X25519+ML-KEM-768" if HAS_PQC else "X25519-ClassicalFallback")
        )
        sig = (
            "ML-DSA-87+Ed25519"
            if HAS_CNSA2
            else ("ML-DSA-65+Ed25519" if HAS_PQC else "Ed25519-ClassicalFallback")
        )
        return {
            "pqc_hybrid_active": HAS_PQC,
            "cnsa_2_0_cat5": HAS_CNSA2,
            "kem_alg": kem,
            "sig_alg": sig,
            "aead_alg": "AES-256-GCM",
            "kdf_alg": "HKDF-SHA-384",
            "db_mac_alg": "HMAC-SHA-384",
        }

    def _ensure_identity(self) -> dict[str, Any]:
        bundle: dict[str, Any] = {}
        changed = False
        if self._key_bundle_path.exists():
            bundle = json.loads(self._key_bundle_path.read_text(encoding="utf-8"))
        else:
            x_sk = x25519.X25519PrivateKey.generate()
            ed_sk = ed25519.Ed25519PrivateKey.generate()
            bundle = {
                "v": 2,
                "created_at": int(time.time()),
                "x25519_sk": _b64e(
                    x_sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
                ),
                "x25519_pk": _b64e(x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
                "ed25519_sk": _b64e(
                    ed_sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
                ),
                "ed25519_pk": _b64e(ed_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
            }
            changed = True

        if not bundle.get("db_hmac_key"):
            bundle["db_hmac_key"] = _b64e(secrets.token_bytes(32))
            changed = True

        if HAS_PQC and mlkem is not None and mldsa is not None:
            if not bundle.get("mlkem768_seed_or_raw"):
                kem768 = mlkem.MLKEM768PrivateKey.generate()
                dsa65 = mldsa.MLDSA65PrivateKey.generate()
                bundle["mlkem768_seed_or_raw"] = _b64e(kem768.private_bytes_raw())
                bundle["mlkem768_pk"] = _b64e(kem768.public_key().public_bytes_raw())
                bundle["mldsa65_seed_or_raw"] = _b64e(dsa65.private_bytes_raw())
                bundle["mldsa65_pk"] = _b64e(dsa65.public_key().public_bytes_raw())
                changed = True
            if HAS_CNSA2 and not bundle.get("mlkem1024_seed"):
                kem1024 = mlkem.MLKEM1024PrivateKey.generate()
                dsa87 = mldsa.MLDSA87PrivateKey.generate()
                bundle["mlkem1024_seed"] = _b64e(kem1024.private_bytes_raw())
                bundle["mlkem1024_pk"] = _b64e(kem1024.public_key().public_bytes_raw())
                bundle["mldsa87_seed"] = _b64e(dsa87.private_bytes_raw())
                bundle["mldsa87_pk"] = _b64e(dsa87.public_key().public_bytes_raw())
                changed = True

        if changed:
            _atomic_write_bytes(
                self._key_bundle_path,
                json.dumps(bundle, indent=2, sort_keys=True).encode("utf-8"),
                mode=0o600,
            )
        return bundle

    def compute_row_hmac(self, table_ctx: str, row_key: str, payload_text: str) -> str:
        """Compute domain-separated HMAC-SHA-384 over a database record."""
        ident = self._ensure_identity()
        mac_key = _b64d(ident["db_hmac_key"])
        msg = f"diagramin-db-v2|{table_ctx}|{row_key}|{payload_text}".encode("utf-8")
        return hmac.new(mac_key, msg, hashlib.sha384).hexdigest()

    def verify_row_hmac(self, table_ctx: str, row_key: str, payload_text: str, mac_hex: str) -> bool:
        expected = self.compute_row_hmac(table_ctx, row_key, payload_text)
        return hmac.compare_digest(expected, str(mac_hex or ""))

    def seal_json(self, payload: dict[str, Any], context: str = "diagramin-vault") -> dict[str, Any]:
        """Encrypt and sign a JSON dictionary using CNSA 2.0 hybrid ML-KEM-1024 + X25519 + AES-256-GCM."""
        ident = self._ensure_identity()
        rec_x_pk = x25519.X25519PublicKey.from_public_bytes(_b64d(ident["x25519_pk"]))
        eph_x_sk = x25519.X25519PrivateKey.generate()
        eph_x_pk_bytes = eph_x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ss_ecdh = eph_x_sk.exchange(rec_x_pk)

        use_1024 = bool(HAS_CNSA2 and mlkem is not None and mldsa is not None and ident.get("mlkem1024_pk"))
        use_768 = bool(not use_1024 and HAS_PQC and mlkem is not None and mldsa is not None and ident.get("mlkem768_pk"))

        ct_pq = b""
        ss_pq = b""
        if use_1024 and mlkem is not None:
            rec_kem_pk = mlkem.MLKEM1024PublicKey.from_public_bytes(_b64d(ident["mlkem1024_pk"]))
            ss_pq, ct_pq = rec_kem_pk.encapsulate()
            alg_label = "X25519-MLKEM1024-HKDF-SHA384-AES256GCM"
            sig_alg_label = "ML-DSA-87+Ed25519"
        elif use_768 and mlkem is not None:
            rec_kem_pk768 = mlkem.MLKEM768PublicKey.from_public_bytes(_b64d(ident["mlkem768_pk"]))
            ss_pq, ct_pq = rec_kem_pk768.encapsulate()
            alg_label = "X25519-MLKEM768-HKDF-SHA384-AES256GCM"
            sig_alg_label = "ML-DSA-65+Ed25519"
        else:
            alg_label = "X25519-HKDF-SHA384-AES256GCM"
            sig_alg_label = "Ed25519"

        salt = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        header = {
            "v": 2,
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
        kek = HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=info).derive(ss_ecdh + ss_pq)

        plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ciphertext = AESGCM(kek).encrypt(nonce, plaintext, aad)

        signing_input = hashlib.sha384(aad + b"|" + ciphertext).digest()
        ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(_b64d(ident["ed25519_sk"]))
        sig_ed = ed_sk.sign(signing_input)

        sig_pq = b""
        if use_1024 and mldsa is not None:
            dsa_sk87 = mldsa.MLDSA87PrivateKey.from_seed_bytes(_b64d(ident["mldsa87_seed"]))
            sig_pq = dsa_sk87.sign(signing_input)
        elif use_768 and mldsa is not None:
            dsa_sk65 = mldsa.MLDSA65PrivateKey.from_seed_bytes(_b64d(ident["mldsa65_seed_or_raw"]))
            sig_pq = dsa_sk65.sign(signing_input)

        return {
            "header": header,
            "ciphertext": _b64e(ciphertext),
            "sig_ed25519": _b64e(sig_ed),
            "sig_pqc": _b64e(sig_pq),
            "sig_mldsa65": _b64e(sig_pq),  # v1 compatibility alias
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
        use_1024 = "MLKEM1024" in alg
        use_768 = "MLKEM768" in alg
        if (use_1024 or use_768) and not (HAS_PQC and mlkem is not None and mldsa is not None):
            raise RuntimeError("PQC envelope requires ML-KEM/ML-DSA runtime support")

        aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ciphertext = _b64d(str(envelope["ciphertext"]))
        signing_input = hashlib.sha384(aad + b"|" + ciphertext).digest()

        ed_pk = ed25519.Ed25519PublicKey.from_public_bytes(_b64d(ident["ed25519_pk"]))
        ed_pk.verify(_b64d(str(envelope.get("sig_ed25519", ""))), signing_input)

        raw_pq_sig = str(envelope.get("sig_pqc") or envelope.get("sig_mldsa65") or "")
        if use_1024 and mldsa is not None:
            dsa_pk87 = mldsa.MLDSA87PublicKey.from_public_bytes(_b64d(ident["mldsa87_pk"]))
            dsa_pk87.verify(_b64d(raw_pq_sig), signing_input)
        elif use_768 and mldsa is not None:
            dsa_pk65 = mldsa.MLDSA65PublicKey.from_public_bytes(_b64d(ident["mldsa65_pk"]))
            dsa_pk65.verify(_b64d(raw_pq_sig), signing_input)

        eph_x_pk_bytes = _b64d(str(header["eph_x25519_pk"]))
        eph_x_pk = x25519.X25519PublicKey.from_public_bytes(eph_x_pk_bytes)
        rec_x_sk = x25519.X25519PrivateKey.from_private_bytes(_b64d(ident["x25519_sk"]))
        ss_ecdh = rec_x_sk.exchange(eph_x_pk)

        ct_pq = _b64d(str(header.get("ct_pq", "")))
        ss_pq = b""
        if use_1024 and mlkem is not None:
            rec_kem1024 = mlkem.MLKEM1024PrivateKey.from_seed_bytes(_b64d(ident["mlkem1024_seed"]))
            ss_pq = rec_kem1024.decapsulate(ct_pq)
        elif use_768 and mlkem is not None:
            rec_kem768 = mlkem.MLKEM768PrivateKey.from_seed_bytes(_b64d(ident["mlkem768_seed_or_raw"]))
            ss_pq = rec_kem768.decapsulate(ct_pq)

        salt = _b64d(str(header["salt"]))
        nonce = _b64d(str(header["nonce"]))
        info = b"pqc-hybrid-v1|" + eph_x_pk_bytes + b"|" + ct_pq + b"|" + expected_context.encode("utf-8")
        kek = HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=info).derive(ss_ecdh + ss_pq)

        plaintext = AESGCM(kek).decrypt(nonce, ciphertext, aad)
        result = json.loads(plaintext.decode("utf-8"))
        if not isinstance(result, dict):
            raise ValueError("Decrypted vault payload is not an object")
        return result

    def sign_attestation_bundle(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Sign an architecture & SBOM attestation bundle with ML-DSA-87 + Ed25519."""
        ident = self._ensure_identity()
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha384(b"diagramin-attestation-v2|" + canonical).digest()

        ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(_b64d(ident["ed25519_sk"]))
        sig_ed = ed_sk.sign(digest)

        sig_pq = b""
        pq_pk = ""
        sig_alg = "Ed25519"
        if HAS_CNSA2 and mldsa is not None and ident.get("mldsa87_seed"):
            dsa87 = mldsa.MLDSA87PrivateKey.from_seed_bytes(_b64d(ident["mldsa87_seed"]))
            sig_pq = dsa87.sign(digest)
            pq_pk = ident["mldsa87_pk"]
            sig_alg = "ML-DSA-87+Ed25519"
        elif HAS_PQC and mldsa is not None and ident.get("mldsa65_seed_or_raw"):
            dsa65 = mldsa.MLDSA65PrivateKey.from_seed_bytes(_b64d(ident["mldsa65_seed_or_raw"]))
            sig_pq = dsa65.sign(digest)
            pq_pk = ident["mldsa65_pk"]
            sig_alg = "ML-DSA-65+Ed25519"

        return {
            "attestation_version": 2,
            "hash_alg": "SHA-384",
            "digest_sha384": digest.hex(),
            "sig_alg": sig_alg,
            "ed25519_pk": ident["ed25519_pk"],
            "pqc_pk": pq_pk,
            "sig_ed25519": _b64e(sig_ed),
            "sig_pqc": _b64e(sig_pq),
            "payload": payload,
        }

    def verify_attestation_bundle(self, bundle: dict[str, Any]) -> bool:
        """Verify an exported ML-DSA-87/65 + Ed25519 signed architecture attestation bundle."""
        if not isinstance(bundle, dict) or not isinstance(bundle.get("payload"), dict):
            return False
        try:
            canonical = json.dumps(bundle["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
            digest = hashlib.sha384(b"diagramin-attestation-v2|" + canonical).digest()
            if not hmac.compare_digest(digest.hex(), str(bundle.get("digest_sha384", ""))):
                return False

            ed_pk = ed25519.Ed25519PublicKey.from_public_bytes(_b64d(str(bundle["ed25519_pk"])))
            ed_pk.verify(_b64d(str(bundle["sig_ed25519"])), digest)

            sig_alg = str(bundle.get("sig_alg", ""))
            if "ML-DSA-87" in sig_alg:
                if not (HAS_CNSA2 and mldsa is not None):
                    return False
                pk87 = mldsa.MLDSA87PublicKey.from_public_bytes(_b64d(str(bundle["pqc_pk"])))
                pk87.verify(_b64d(str(bundle["sig_pqc"])), digest)
            elif "ML-DSA-65" in sig_alg:
                if not (HAS_PQC and mldsa is not None):
                    return False
                pk65 = mldsa.MLDSA65PublicKey.from_public_bytes(_b64d(str(bundle["pqc_pk"])))
                pk65.verify(_b64d(str(bundle["sig_pqc"])), digest)
            return True
        except Exception:
            return False

    def load_secrets(self) -> dict[str, Any]:
        for candidate in (self.vault_path, self.vault_path.with_suffix(".pqc.json.bak")):
            if candidate.exists():
                try:
                    env = json.loads(candidate.read_text(encoding="utf-8"))
                    return self.open_json(env)
                except Exception:
                    continue
        return {"github_pat": "", "host_tokens": {}, "use_local_gh_cli": True}

    def save_secrets(self, data: dict[str, Any]) -> None:
        envelope = self.seal_json(data)
        serialized = json.dumps(envelope, indent=2, sort_keys=True).encode("utf-8")
        _atomic_write_bytes(self.vault_path, serialized, mode=0o600)
        _atomic_write_bytes(self.vault_path.with_suffix(".pqc.json.bak"), serialized, mode=0o600)

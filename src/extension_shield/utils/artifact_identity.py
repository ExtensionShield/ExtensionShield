"""Identity of the package file a scan analyzed.

A scan report is only meaningful for the exact bytes it looked at. This module
records those bytes: the SHA-256 of the file as received, the SHA-256 of the ZIP
payload inside a CRX, and, for CRX3, the extension id derived from the signing
key together with whether the signature over the payload verifies.

Nothing here feeds a score or a verdict.
"""

from __future__ import annotations

import hashlib
import logging
import struct
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

CRX_MAGIC = b"Cr24"
_SIGNATURE_CONTEXT = b"CRX3 SignedData\x00"
_MAX_HEADER_BYTES = 1 << 20
_CHUNK = 1 << 16

# Signature states. Only VERIFIED lets an artifact take part in a parent link.
SIGNATURE_VERIFIED = "verified"
SIGNATURE_INVALID = "invalid"
SIGNATURE_UNCHECKED = "unchecked"
SIGNATURE_NONE = "none"


@dataclass(frozen=True)
class ArtifactIdentity:
    """What was analyzed, as bytes."""

    container: str  # "crx3", "crx2" or "zip"
    file_sha256: str
    payload_sha256: str
    size_bytes: int
    key_id: Optional[str] = None
    signature: str = SIGNATURE_NONE

    @property
    def artifact_id(self) -> str:
        return f"sha256:{self.file_sha256}"

    def to_dict(self) -> Dict[str, object]:
        data = asdict(self)
        data["artifact_id"] = self.artifact_id
        return data


def key_id_from_bytes(raw: bytes) -> str:
    """Chrome's extension id alphabet: each hex digit of the 16 bytes maps to a-p."""
    return "".join(chr(ord("a") + int(ch, 16)) for ch in raw[:16].hex())


def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if pos >= len(buf) or shift > 63:
            raise ValueError("truncated varint")
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7


def _length_delimited_fields(buf: bytes) -> Iterator[Tuple[int, bytes]]:
    """Yield (field number, bytes) for every length-delimited protobuf field."""
    pos = 0
    while pos < len(buf):
        tag, pos = _read_varint(buf, pos)
        field, wire = tag >> 3, tag & 7
        if wire == 2:
            length, pos = _read_varint(buf, pos)
            if pos + length > len(buf):
                raise ValueError("truncated field")
            yield field, buf[pos : pos + length]
            pos += length
        elif wire == 0:
            _, pos = _read_varint(buf, pos)
        elif wire == 1:
            pos += 8
        elif wire == 5:
            pos += 4
        else:
            raise ValueError("unsupported wire type")


def _parse_crx3_header(header: bytes) -> Tuple[bytes, List[Tuple[str, bytes, bytes]]]:
    """Return (signed_header_data, [(algorithm, public_key, signature)])."""
    signed_header = b""
    proofs: List[Tuple[str, bytes, bytes]] = []
    for field, value in _length_delimited_fields(header):
        if field in (2, 3):
            public_key = signature = b""
            for sub_field, sub_value in _length_delimited_fields(value):
                if sub_field == 1:
                    public_key = sub_value
                elif sub_field == 2:
                    signature = sub_value
            proofs.append(("rsa" if field == 2 else "ecdsa", public_key, signature))
        elif field == 10000:
            signed_header = value
    return signed_header, proofs


def _crx_id_from_signed_header(signed_header: bytes) -> Optional[bytes]:
    for field, value in _length_delimited_fields(signed_header):
        if field == 1 and len(value) == 16:
            return value
    return None


def _hash_from(handle, extra: Optional["hashlib._Hash"] = None) -> Tuple[str, int]:
    """SHA-256 of the rest of the file. `extra` is updated with the same bytes."""
    digest = hashlib.sha256()
    total = 0
    for chunk in iter(lambda: handle.read(_CHUNK), b""):
        digest.update(chunk)
        if extra is not None:
            extra.update(chunk)
        total += len(chunk)
    return digest.hexdigest(), total


def _verify(algorithm: str, public_key: bytes, signature: bytes, digest: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

    try:
        key = serialization.load_der_public_key(public_key)
        prehashed = utils.Prehashed(hashes.SHA256())
        if algorithm == "rsa" and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, digest, padding.PKCS1v15(), prehashed)
            return True
        if algorithm == "ecdsa" and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, digest, ec.ECDSA(prehashed))
            return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    return False


def identify_artifact(path: str) -> Optional[ArtifactIdentity]:
    """Identify a CRX or ZIP file. Returns None when the path is not a readable file."""
    try:
        file_path = Path(path)
        if not file_path.is_file():
            return None
        with open(file_path, "rb") as handle:
            file_sha256, size = _hash_from(handle)
            handle.seek(0)
            if handle.read(4) != CRX_MAGIC:
                # A plain ZIP is its own payload.
                return ArtifactIdentity("zip", file_sha256, file_sha256, size)

            version = struct.unpack("<I", handle.read(4))[0]
            if version == 2:
                key_len, sig_len = struct.unpack("<II", handle.read(8))
                if key_len + sig_len > _MAX_HEADER_BYTES:
                    return None
                public_key = handle.read(key_len)
                handle.seek(sig_len, 1)
                payload_sha256, _ = _hash_from(handle)
                key_id = key_id_from_bytes(hashlib.sha256(public_key).digest())
                return ArtifactIdentity(
                    "crx2", file_sha256, payload_sha256, size, key_id, SIGNATURE_UNCHECKED
                )
            if version != 3:
                return None

            header_len = struct.unpack("<I", handle.read(4))[0]
            if header_len > _MAX_HEADER_BYTES:
                return None
            header = handle.read(header_len)

            signed = hashlib.sha256()
            try:
                signed_header, proofs = _parse_crx3_header(header)
                crx_id = _crx_id_from_signed_header(signed_header)
            except ValueError:
                signed_header, proofs, crx_id = b"", [], None
            signed.update(_SIGNATURE_CONTEXT)
            signed.update(struct.pack("<I", len(signed_header)))
            signed.update(signed_header)
            payload_sha256, _ = _hash_from(handle, signed)

            if crx_id is None:
                return ArtifactIdentity(
                    "crx3", file_sha256, payload_sha256, size, None, SIGNATURE_INVALID
                )

            # The id is bound to the key: only a proof whose key hashes to the id
            # in the signed header can speak for that id.
            digest = signed.digest()
            state = SIGNATURE_INVALID
            for algorithm, public_key, signature in proofs:
                if hashlib.sha256(public_key).digest()[:16] != crx_id:
                    continue
                if _verify(algorithm, public_key, signature, digest):
                    state = SIGNATURE_VERIFIED
                    break
            return ArtifactIdentity(
                "crx3", file_sha256, payload_sha256, size, key_id_from_bytes(crx_id), state
            )
    except (OSError, struct.error) as exc:
        logger.warning("Could not identify the artifact: %s", describe(exc))
        return None

"""The package file a scan analyzed is identified by its bytes and its signing key."""

import hashlib
import io
import struct
import zipfile

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from extension_shield.utils.artifact_identity import (
    SIGNATURE_INVALID,
    SIGNATURE_NONE,
    SIGNATURE_UNCHECKED,
    SIGNATURE_VERIFIED,
    identify_artifact,
    key_id_from_bytes,
)


def _zip_bytes(version="1.0.0", extra=b""):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", '{"manifest_version": 3, "version": "%s"}' % version)
        zf.writestr("background.js", b"console.log('x');" + extra)
    return buf.getvalue()


def _varint(value):
    out = b""
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out += bytes([byte | 0x80])
        else:
            return out + bytes([byte])


def _field(number, payload):
    return _varint((number << 3) | 2) + _varint(len(payload)) + payload


def _spki(key):
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _crx3(payload, key, *, crx_id=None, extra_proofs=()):
    """Build a CRX3 the way Chrome packs one: proofs over the signed header and ZIP."""
    public = _spki(key)
    crx_id = crx_id if crx_id is not None else hashlib.sha256(public).digest()[:16]
    signed_header = _field(1, crx_id)
    signed = b"CRX3 SignedData\x00" + struct.pack("<I", len(signed_header)) + signed_header + payload
    if isinstance(key, rsa.RSAPrivateKey):
        signature = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        proof_field = 2
    else:
        signature = key.sign(signed, ec.ECDSA(hashes.SHA256()))
        proof_field = 3
    header = b"".join(extra_proofs)
    header += _field(proof_field, _field(1, public) + _field(2, signature))
    header += _field(10000, signed_header)
    return b"Cr24" + struct.pack("<II", 3, len(header)) + header + payload


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def test_zip_is_its_own_payload(tmp_path):
    data = _zip_bytes()
    identity = identify_artifact(_write(tmp_path, "a.zip", data))
    digest = hashlib.sha256(data).hexdigest()
    assert identity.container == "zip"
    assert identity.file_sha256 == identity.payload_sha256 == digest
    assert identity.artifact_id == f"sha256:{digest}"
    assert identity.size_bytes == len(data)
    assert identity.key_id is None
    assert identity.signature == SIGNATURE_NONE


def test_crx3_signature_verifies_and_id_comes_from_key(tmp_path, rsa_key):
    payload = _zip_bytes()
    crx = _crx3(payload, rsa_key)
    identity = identify_artifact(_write(tmp_path, "a.crx", crx))
    assert identity.container == "crx3"
    assert identity.signature == SIGNATURE_VERIFIED
    assert identity.file_sha256 == hashlib.sha256(crx).hexdigest()
    assert identity.payload_sha256 == hashlib.sha256(payload).hexdigest()
    assert identity.key_id == key_id_from_bytes(hashlib.sha256(_spki(rsa_key)).digest())
    assert len(identity.key_id) == 32 and set(identity.key_id) <= set("abcdefghijklmnop")


def test_crx3_ecdsa_proof_verifies(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    identity = identify_artifact(_write(tmp_path, "a.crx", _crx3(_zip_bytes(), key)))
    assert identity.signature == SIGNATURE_VERIFIED


def test_crx3_with_changed_payload_is_invalid(tmp_path, rsa_key):
    crx = bytearray(_crx3(_zip_bytes(), rsa_key))
    crx[-10] ^= 0xFF
    identity = identify_artifact(_write(tmp_path, "a.crx", bytes(crx)))
    assert identity.signature == SIGNATURE_INVALID
    assert identity.key_id is not None  # still the claimed id, but unverified


def test_crx3_claiming_another_extensions_id_is_invalid(tmp_path, rsa_key):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    victim_id = hashlib.sha256(_spki(other)).digest()[:16]
    crx = _crx3(_zip_bytes(), rsa_key, crx_id=victim_id)
    identity = identify_artifact(_write(tmp_path, "a.crx", crx))
    # The signature is good for the attacker's key, which does not hash to the id.
    assert identity.signature == SIGNATURE_INVALID


def test_crx3_extra_publisher_proof_does_not_matter(tmp_path, rsa_key):
    publisher = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    extra = _field(2, _field(1, _spki(publisher)) + _field(2, b"\x00" * 256))
    crx = _crx3(_zip_bytes(), rsa_key, extra_proofs=(extra,))
    assert identify_artifact(_write(tmp_path, "a.crx", crx)).signature == SIGNATURE_VERIFIED


def test_crx3_with_garbage_header_is_invalid_not_an_error(tmp_path):
    payload = _zip_bytes()
    header = b"\xff\xff\xff\xff\xff"
    crx = b"Cr24" + struct.pack("<II", 3, len(header)) + header + payload
    identity = identify_artifact(_write(tmp_path, "a.crx", crx))
    assert identity.signature == SIGNATURE_INVALID
    assert identity.key_id is None
    assert identity.payload_sha256 == hashlib.sha256(payload).hexdigest()


def test_crx2_reports_key_id_unchecked(tmp_path):
    payload = _zip_bytes()
    key = b"k" * 40
    crx = b"Cr24" + struct.pack("<III", 2, len(key), 8) + key + b"s" * 8 + payload
    identity = identify_artifact(_write(tmp_path, "a.crx", crx))
    assert identity.container == "crx2"
    assert identity.signature == SIGNATURE_UNCHECKED
    assert identity.payload_sha256 == hashlib.sha256(payload).hexdigest()


def test_what_is_read_from_a_package_describes_the_bytes_intake_named(tmp_path, rsa_key):
    from extension_shield.core import intake

    payload = _zip_bytes()
    for name, data in (("signed.crx", _crx3(payload, rsa_key)), ("plain.zip", payload)):
        path = _write(tmp_path, name, data)

        named = intake.claim(path, intake.LOCAL_FILE)
        identity = identify_artifact(path)

        assert named["sha256"] == hashlib.sha256(data).hexdigest() == identity.file_sha256
        assert named["subject_id"] == identity.artifact_id
        assert named["size_bytes"] == len(data) == identity.size_bytes
        # The container and signature are read from the package; intake does not open it.
        assert set(named) == {"subject_id", "sha256", "size_bytes", "source", "host", "hashed"}


def test_directory_and_missing_path_have_no_identity(tmp_path):
    assert identify_artifact(str(tmp_path)) is None
    assert identify_artifact(str(tmp_path / "nope.crx")) is None


def test_facts_builder_takes_the_hash_instead_of_hashing_a_directory(tmp_path):
    from extension_shield.governance.facts_builder import FactsBuilder

    facts = FactsBuilder(scan_id="s").build(
        manifest_data={"name": "x", "version": "1", "manifest_version": 3},
        artifact_hash="sha256:abc",
    )
    assert facts.artifact_hash == "sha256:abc"
    # A directory used to log "Is a directory" and store nothing.
    facts = FactsBuilder(scan_id="s").build(
        manifest_data={"name": "x", "version": "1", "manifest_version": 3},
        artifact_path=str(tmp_path),
    )
    assert facts.artifact_hash is None

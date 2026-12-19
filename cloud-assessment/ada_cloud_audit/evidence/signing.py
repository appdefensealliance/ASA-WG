"""Ed25519 signatures on results files, lab key pairs and the trusted-keys file.

A lab signs each results file with its own private key. The signature
covers the document without its ``signature`` member, serialized
canonically (sorted keys, no whitespace, UTF-8), so re-indenting or
reordering the file does not break it but changing any value does.

Error messages name the file and the problem only; they never include
file contents or key bytes, nor a signing key setting that looks like a key.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ALGORITHM = "Ed25519"
SIGNATURE_MEMBERS = frozenset({"algorithm", "key_fingerprint", "value"})

# How an Ed25519 PKCS8 private key starts in base64 (RFC 8410 version 1, and
# version 2, which also carries the public key).
_KEY_CONTENT_PREFIXES = ("MC4CAQAwBQYDK2Vw", "MFECAQEwBQYDK2Vw")

REDACTED = "[redacted: looks like key content]"
# A run of base64 long enough to be a line of any PEM body.
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/=]{40,}")


class SigningError(Exception):
    """A signing key, key pair or trusted-keys file can't be used."""


class VerificationError(Exception):
    """A document's signature does not check out.

    ``reason`` is one of ``"unsigned"``, ``"untrusted key"`` or
    ``"invalid signature"``.
    """

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


@dataclass(frozen=True)
class TrustedKey:
    lab_name: str
    public_key_raw: bytes
    fingerprint: str


def canonical_bytes(doc: dict) -> bytes:
    """The bytes a signature covers: ``doc`` without ``signature``, canonically serialized."""
    body = {k: v for k, v in doc.items() if k != "signature"}
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def fingerprint(public_key_raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_key_raw).hexdigest()


def _public_raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def looks_like_key_content(value: str) -> bool:
    """True if a signing key setting holds the key itself rather than a path to it.

    The base64 prefixes are matched anywhere, so quotes, a byte order mark or
    a ``NAME=`` in front of the key don't hide it; no real path contains them.
    """
    return (
        "\n" in value
        or "\r" in value
        or "-----BEGIN" in value
        or any(prefix in value for prefix in _KEY_CONTENT_PREFIXES)
    )


def _may_be_key_part(arg: str) -> bool:
    """True for an argument that is, or may be a piece of, a private key."""
    return (
        looks_like_key_content(arg)
        or "PRIVATE" in arg
        or "-----" in arg  # PEM armour, split off by the shell
        or _BASE64_RUN.search(arg) is not None
    )


def redact_key_content(text: str, args: list[str]) -> str:
    """``text`` (an error message quoting ``args``) with any key content replaced.

    Each argument that may be part of a key is replaced, as given and as
    ``repr`` quotes it, by ``REDACTED``; if the result still looks like key
    content, the whole text is.
    """
    suspect = {str(a) for a in args if a and _may_be_key_part(str(a))}
    forms = suspect | {repr(a)[1:-1] for a in suspect}
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, REDACTED)
    marker = re.escape(REDACTED)
    text = re.sub(rf"{marker}(?:\s+{marker})+", REDACTED, text)
    if "PRIVATE KEY" in text or looks_like_key_content(text):
        return REDACTED
    return text


def _key_content_error(setting: str) -> SigningError:
    # Never include the value: it is (or looks like) the private key.
    return SigningError(
        f"{setting} looks like key content, not a file path; "
        "set it to the path of the .key file"
    )


def load_signing_key(setting: str, source: str) -> Ed25519PrivateKey:
    """Load the private key a signing key setting names; ``source`` names the setting.

    The setting is a path. A value that looks like the key itself is refused
    without being echoed, so a key held in a CI variable never reaches the
    console or a log.
    """
    # An empty path is what `--signing-key "$UNSET_VAR"` passes: a missing key.
    if not setting:
        raise SigningError(f"{source}: the path is empty")
    if looks_like_key_content(setting):
        raise _key_content_error(f"the {source} setting")
    return load_private_key(Path(setting))


def load_private_key(path: Path) -> Ed25519PrivateKey:
    """Load an unencrypted PEM PKCS8 Ed25519 private key."""
    if looks_like_key_content(str(path)):
        raise _key_content_error("the signing key setting")
    path = Path(path)
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        raise SigningError(f"signing key {path}: file not found") from None
    except OSError as exc:
        raise SigningError(
            f"signing key {path}: cannot read ({exc.strerror or type(exc).__name__})"
        ) from None
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except TypeError:
        raise SigningError(
            f"signing key {path}: encrypted private keys are not supported"
        ) from None
    except (ValueError, UnsupportedAlgorithm):
        raise SigningError(f"signing key {path}: not a PEM private key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError(f"signing key {path}: not an Ed25519 private key")
    return key


def sign_document(doc: dict, key: Ed25519PrivateKey) -> dict:
    """Return a copy of ``doc`` with a ``signature`` over its canonical bytes."""
    signed = copy.deepcopy(doc)
    signed["signature"] = {
        "algorithm": ALGORITHM,
        "key_fingerprint": fingerprint(_public_raw(key)),
        "value": base64.b64encode(key.sign(canonical_bytes(doc))).decode("ascii"),
    }
    return signed


def load_trusted_keys(path: Path) -> dict[str, TrustedKey]:
    """Load ``{"keys": [{"lab_name": ..., "public_key": <base64>}]}``, keyed by fingerprint.

    A public key listed more than once is an error, so a signature is
    never attributable to two labs.
    """
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SigningError(f"trusted keys {path}: file not found") from None
    except OSError as exc:
        raise SigningError(
            f"trusted keys {path}: cannot read ({exc.strerror or type(exc).__name__})"
        ) from None
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise SigningError(f"trusted keys {path}: not a UTF-8 JSON file") from None
    entries = data.get("keys") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise SigningError(f'trusted keys {path}: expected an object with a "keys" list')

    trusted: dict[str, TrustedKey] = {}
    for index, entry in enumerate(entries):
        lab_name = entry.get("lab_name") if isinstance(entry, dict) else None
        encoded = entry.get("public_key") if isinstance(entry, dict) else None
        if not isinstance(lab_name, str) or not lab_name.strip() or not isinstance(encoded, str):
            raise SigningError(
                f'trusted keys {path}: entry {index} needs "lab_name" and "public_key" strings'
            )
        try:
            raw = base64.b64decode(encoded.strip(), validate=True)
            Ed25519PublicKey.from_public_bytes(raw)
        except (binascii.Error, ValueError):
            raise SigningError(
                f"trusted keys {path}: entry {index} ({lab_name}): "
                "public_key is not a base64 32-byte Ed25519 public key"
            ) from None
        fp = fingerprint(raw)
        if fp in trusted:
            raise SigningError(
                f"trusted keys {path}: key {fp} is listed more than once "
                f"({trusted[fp].lab_name!r} and {lab_name!r})"
            )
        trusted[fp] = TrustedKey(lab_name=lab_name, public_key_raw=raw, fingerprint=fp)
    return trusted


def verify_signature(doc: dict, trusted: dict[str, TrustedKey]) -> TrustedKey:
    """Return the trusted key that signed ``doc``, or raise ``VerificationError``."""
    signature = doc.get("signature")
    if signature is None:
        raise VerificationError("unsigned")
    # The signature does not cover its own object, so anything else in it is unsigned.
    if isinstance(signature, dict) and set(signature) - SIGNATURE_MEMBERS:
        raise VerificationError("invalid signature", "unexpected members")
    if not isinstance(signature, dict) or signature.get("algorithm") != ALGORITHM:
        raise VerificationError("invalid signature", f"not an {ALGORITHM} signature")
    key_fp = signature.get("key_fingerprint")
    if not isinstance(key_fp, str):
        raise VerificationError("untrusted key", "no key fingerprint")
    key = trusted.get(key_fp)
    if key is None:
        raise VerificationError("untrusted key", f"{key_fp} is not in the trusted keys")
    value = signature.get("value")
    try:
        if not isinstance(value, str):
            raise ValueError
        sig_bytes = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise VerificationError("invalid signature", "value is not base64") from None
    try:
        content = canonical_bytes(doc)
    except Exception as exc:  # for example a lone surrogate, which has no UTF-8 form
        raise VerificationError(
            "invalid signature", f"content has no canonical form ({type(exc).__name__})"
        ) from None
    try:
        Ed25519PublicKey.from_public_bytes(key.public_key_raw).verify(sig_bytes, content)
    except InvalidSignature:
        raise VerificationError(
            "invalid signature", f"does not match the content for key {key_fp}"
        ) from None
    return key


def _write_new(path: Path, data: bytes, mode: int) -> None:
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def generate_keypair(out_dir: Path, name: str) -> tuple[Path, Path, str]:
    """Write ``<name>.key`` (PEM PKCS8, mode 0600) and ``<name>.pub`` (base64 raw key).

    Refuses, writing nothing, if either file already exists. Returns the
    two paths and the public key's fingerprint.
    """
    out_dir = Path(out_dir)
    if not name or name in (".", "..") or Path(name).name != name:
        raise SigningError(f"key name {name!r}: must be a plain file name")
    key_path = out_dir / f"{name}.key"
    pub_path = out_dir / f"{name}.pub"
    existing = [p for p in (key_path, pub_path) if p.exists() or p.is_symlink()]
    if existing:
        raise SigningError(
            "refusing to overwrite " + " and ".join(str(p) for p in existing)
        )

    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    raw = _public_raw(key)
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SigningError(
            f"cannot create {out_dir} ({exc.strerror or type(exc).__name__})"
        ) from None
    try:
        _write_new(key_path, pem, 0o600)
        try:
            _write_new(pub_path, base64.b64encode(raw) + b"\n", 0o644)
        except BaseException:
            key_path.unlink(missing_ok=True)
            raise
    except FileExistsError as exc:
        raise SigningError(f"refusing to overwrite {exc.filename}") from None
    except OSError as exc:
        raise SigningError(
            f"cannot write the key pair in {out_dir} ({exc.strerror or type(exc).__name__})"
        ) from None
    return key_path, pub_path, fingerprint(raw)

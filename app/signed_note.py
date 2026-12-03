"""Signed notes with Ed25519 keys (c2sp.org/signed-note), as Go's golang.org/x/mod/sumdb/note writes them.

A note is a text ending in a newline, a blank line, then signature lines "— <key name> <base64>".
A key's base64 can itself hold "+", so a key is cut at its first "+" signs only, never at every one.
"""

import base64
import hashlib
import unicodedata
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ED25519 = b"\x01"  # the signature type byte
SIGNATURE_LINE = "— "
MAX_SIGNATURES = 16


def good_name(name: str) -> bool:
    """A key name is not empty and holds no space, "+" or control character."""
    return bool(name) and not any(
        char.isspace() or char == "+" or unicodedata.category(char) == "Cc" for char in name)


def key_id(name: str, public: bytes) -> bytes:
    return hashlib.sha256(name.encode() + b"\n" + ED25519 + public).digest()[:4]


def encoded(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def decoded(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


@dataclass(frozen=True)
class Verifier:
    name: str
    id: bytes
    public: Ed25519PublicKey


@dataclass(frozen=True)
class Signer:
    name: str
    id: bytes
    private: Ed25519PrivateKey
    verifier: str  # the matching verifier key, as text


def verifier_text(name: str, public: bytes) -> str:
    return f"{name}+{key_id(name, public).hex()}+{encoded(ED25519 + public)}"


def checked_id(name: str, hex_id: str, public: bytes) -> bytes:
    if not good_name(name) or len(hex_id) != 8 or bytes.fromhex(hex_id) != key_id(name, public):
        raise ValueError("not a key")
    return key_id(name, public)


def verifier(text: str) -> Verifier:
    """A verifier key, <name>+<key ID>+<base64>. ValueError otherwise."""
    name, hex_id, key = text.split("+", 2)
    raw = decoded(key)
    if len(raw) != 33 or raw[:1] != ED25519:
        raise ValueError("not a key")
    return Verifier(name, checked_id(name, hex_id, raw[1:]), Ed25519PublicKey.from_public_bytes(raw[1:]))


def signer(text: str) -> Signer:
    """A signer key, PRIVATE+KEY+<name>+<key ID>+<base64>. ValueError otherwise."""
    private_, key_, name, hex_id, key = text.split("+", 4)
    raw = decoded(key)
    if (private_, key_) != ("PRIVATE", "KEY") or len(raw) != 33 or raw[:1] != ED25519:
        raise ValueError("not a key")
    private = Ed25519PrivateKey.from_private_bytes(raw[1:])
    public = private.public_key().public_bytes_raw()
    return Signer(name, checked_id(name, hex_id, public), private, verifier_text(name, public))


def generate(name: str) -> tuple[str, str]:
    """A new key pair: the signer key and the verifier key, as text."""
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes_raw()
    signing = f"PRIVATE+KEY+{name}+{key_id(name, public).hex()}+{encoded(ED25519 + private.private_bytes_raw())}"
    return signing, verifier_text(name, public)


def sign(text: str, key: Signer) -> str:
    return f"{text}\n{SIGNATURE_LINE}{key.name} {encoded(key.id + key.private.sign(text.encode()))}\n"


def opened(note: str) -> tuple[str, list[tuple[str, bytes, bytes]]]:
    """The text and the signatures (key name, key ID, signature) of a well-formed note. ValueError otherwise."""
    text, blank, lines = note.rpartition("\n\n")
    if not blank or not lines.endswith("\n"):
        raise ValueError("not a note")
    text += "\n"
    if any(unicodedata.category(char) == "Cc" for char in text.replace("\n", "")):
        raise ValueError("not a note")
    signatures = []
    for line in lines.removesuffix("\n").split("\n"):
        name, space, key = line.removeprefix(SIGNATURE_LINE).partition(" ")
        raw = decoded(key)
        if not line.startswith(SIGNATURE_LINE) or not space or not good_name(name) or len(raw) < 5:
            raise ValueError("not a note")
        signatures.append((name, raw[:4], raw[4:]))
    if len(signatures) > MAX_SIGNATURES:
        raise ValueError("not a note")
    return text, signatures


def verifies(key: Verifier, text: str, signature: bytes) -> bool:
    try:
        key.public.verify(signature, text.encode())
    except InvalidSignature:
        return False
    return True

"""
crypto_core.py -- cryptographic primitives (Section III-C of the paper).

AES-256-GCM  : file encryption            C = Enc_Kfile(F, IV)
RSA-OAEP     : file-key wrapping          WK_u = Wrap_PKu(Kfile)
RSA-PSS      : request signing            sigma = Sign_SKS(H(Req))
SHA-256      : request digest             H(Req)
"""
import os
import json
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag

RSA_BITS = 3072          # ~128-bit security level
IV_BYTES = 12            # 96-bit GCM nonce

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def canonical(obj) -> bytes:
    """Deterministic encoding so the signer and the verifier hash identical bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def H(req: dict) -> bytes:
    """H(Req): SHA-256 digest of the canonical request."""
    return hashlib.sha256(canonical(req)).digest()


# ---------------- key generation ----------------
def generate_rsa_keypair():
    sk = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    return sk, sk.public_key()


def generate_file_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)          # K_file <- GenerateKey()


# ---------------- AES-256-GCM ----------------
def enc_aes(k_file: bytes, F: bytes, aad: bytes):
    iv = os.urandom(IV_BYTES)                           # fresh IV per encryption
    C = AESGCM(k_file).encrypt(iv, F, aad)             # ciphertext || 16-byte tag
    return C, iv


def dec_aes(k_file: bytes, C: bytes, iv: bytes, aad: bytes) -> bytes:
    return AESGCM(k_file).decrypt(iv, C, aad)          # raises InvalidTag on tampering


# ---------------- RSA-OAEP ----------------
def wrap(pk, k_file: bytes) -> bytes:
    return pk.encrypt(k_file, OAEP)


def unwrap(sk, wk: bytes) -> bytes:
    return sk.decrypt(wk, OAEP)


# ---------------- RSA-PSS over H(Req) ----------------
def sign(sk_s, req: dict) -> bytes:
    return sk_s.sign(H(req), PSS, utils.Prehashed(hashes.SHA256()))


def verify(pk_s, req: dict, sigma: bytes) -> bool:
    try:
        pk_s.verify(sigma, H(req), PSS, utils.Prehashed(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


__all__ = ["canonical", "H", "generate_rsa_keypair", "generate_file_key", "enc_aes", "dec_aes",
           "wrap", "unwrap", "sign", "verify", "InvalidTag", "RSA_BITS"]

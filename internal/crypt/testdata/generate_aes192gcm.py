"""Generate the synthetic AES-192-GCM vector with an independent library.

Run with Python cryptography installed. The OpenVPN packet test uses the same
key, nonce and AAD layout while verifying the 24-byte key and implicit-IV
offset rules from the wire format.
"""
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = bytes(range(0x00, 0x18))
nonce = bytes(range(0x10, 0x1C))
aad = bytes(range(0x28, 0x30))
plaintext = b"AES-192-GCM synthetic OpenVPN packet"
out = AESGCM(key).encrypt(nonce, plaintext, aad)
print("ciphertext=" + out[:-16].hex())
print("tag=" + out[-16:].hex())

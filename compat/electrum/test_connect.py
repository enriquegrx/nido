"""Simulate Electrum's public API, send to the Rust integration test and wait for its receipt."""
import base64
import select
import sys
import time
from unittest.mock import MagicMock
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

for module in ("PyQt6", "PyQt6.QtCore", "PyQt6.QtWidgets", "electrum", "electrum.crypto",
               "electrum.plugin", "electrum.wallet"):
    sys.modules[module] = MagicMock()


class Wallet:
    def get_master_public_key(self):
        return "xpub" + "1" * 107

    def get_receiving_addresses(self, *, slice_start, slice_stop):
        assert (slice_start, slice_stop) == (0, 1)
        return ["synthetic"]

    def get_txin_type(self, address):
        return "p2pkh"


sys.modules["electrum"].constants.net.NET_NAME = "mainnet"
sys.modules["electrum.wallet"].Standard_Wallet = Wallet
sys.modules["electrum.plugin"].BasePlugin = object
sys.modules["electrum.crypto"].chacha20_poly1305_encrypt = (
    lambda key, nonce, associated_data, data:
    ChaCha20Poly1305(key).encrypt(nonce, data, associated_data))
sys.modules["electrum.crypto"].chacha20_poly1305_decrypt = (
    lambda key, nonce, associated_data, data:
    ChaCha20Poly1305(key).decrypt(nonce, data, associated_data))
from nido_connect.qt import VERSION, acknowledged, proposal, receive, send

assert VERSION == "0.2.0"
for wallet in (object(), Wallet()):
    if isinstance(wallet, Wallet):
        wallet.get_master_public_key = lambda: "xprv" + "1" * 107
    try:
        proposal(wallet)
    except ValueError:
        continue
    raise AssertionError("Unsupported wallet accepted")
sock, key, nonce = send(
    sys.argv[1] + "." + base64.urlsafe_b64encode(bytes(32)).decode().rstrip("="),
    proposal(Wallet()))
assert not acknowledged(key, nonce, b"x" * 40)
deadline = time.monotonic() + 5
while (result := receive(sock, key, nonce)) is None:
    assert time.monotonic() < deadline, "Receipt timeout"
    select.select([sock], [], [], 0.1)
assert result is True
sock.close()

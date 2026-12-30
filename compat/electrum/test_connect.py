"""Simulate Electrum's public API and send to the Rust integration test."""
import base64
import sys
from unittest.mock import MagicMock
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

for module in ("PyQt6", "PyQt6.QtWidgets", "electrum", "electrum.crypto",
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
from nido_connect.qt import proposal, send

for wallet in (object(), Wallet()):
    if isinstance(wallet, Wallet):
        wallet.get_master_public_key = lambda: "xprv" + "1" * 107
    try:
        proposal(wallet)
    except ValueError:
        continue
    raise AssertionError("Unsupported wallet accepted")
send(sys.argv[1] + "." + base64.urlsafe_b64encode(bytes(32)).decode().rstrip("="),
     proposal(Wallet()))

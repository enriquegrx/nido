import base64
import json
import re
import secrets
import socket
import weakref

from PyQt6.QtWidgets import QApplication, QInputDialog, QLineEdit
from electrum import constants
from electrum.crypto import chacha20_poly1305_encrypt
from electrum.plugin import BasePlugin, hook
from electrum.wallet import Standard_Wallet


def proposal(wallet):
    if not isinstance(wallet, Standard_Wallet):
        raise ValueError()
    network = constants.net.NET_NAME
    key = wallet.get_master_public_key()
    if network not in ("mainnet", "testnet4", "signet", "regtest"):
        raise ValueError()
    if not re.fullmatch(r"[xyztuv]pub[1-9A-HJ-NP-Za-km-z]{107}", key):
        raise ValueError()
    address = wallet.get_receiving_addresses(slice_start=0, slice_stop=1)[0]
    kind = wallet.get_txin_type(address)
    if kind not in ("p2pkh", "p2wpkh", "p2wpkh-p2sh"):
        raise ValueError()
    return json.dumps([key, kind, address, network]).encode()


def send(code, data):
    match = re.fullmatch(r"([0-9]{4,5})\.([A-Za-z0-9_-]{43})", code.strip())
    if not match or not 1024 <= int(match[1]) <= 65535:
        raise ValueError()
    key = base64.urlsafe_b64decode(match[2] + "=")
    if base64.urlsafe_b64encode(key).decode().rstrip("=") != match[2]:
        raise ValueError()
    nonce = secrets.token_bytes(12)
    packet = nonce + chacha20_poly1305_encrypt(
        key=key, nonce=nonce, associated_data=b"NIDO++ Connect v1", data=data)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(packet, ("127.0.0.1", int(match[1])))


class Plugin(BasePlugin):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.actions = weakref.WeakKeyDictionary()
        from electrum.gui.qt.main_window import ElectrumWindow
        for window in QApplication.topLevelWidgets():
            if isinstance(window, ElectrumWindow) and hasattr(window, "tools_menu"):
                self.load_wallet(getattr(window, "wallet", None), window)

    @hook
    def load_wallet(self, wallet, window):
        if isinstance(wallet, Standard_Wallet) and window not in self.actions:
            action = window.tools_menu.addAction("NIDO ++ Connect…")
            action.triggered.connect(lambda: self.pair(window))
            self.actions[window] = action

    @hook
    def close_wallet(self, wallet):
        for window in list(self.actions):
            if window.wallet is wallet:
                self.actions.pop(window).deleteLater()

    def on_close(self):
        for action in self.actions.values():
            action.deleteLater()
        self.actions.clear()

    def pair(self, window):
        try:
            data = proposal(window.wallet)
        except Exception:
            window.show_error("Cuenta no compatible con NIDO ++ Connect.")
            return
        code, ok = QInputDialog.getText(
            window, "NIDO ++ Connect",
            "Solo usa el código de tu propia ventana de NIDO ++. Al aceptar compartirás "
            "la clave pública maestra, el tipo, la primera dirección y la red. "
            "Esto permite ver todo el historial de la cuenta.\nCódigo temporal",
            QLineEdit.EchoMode.Password)
        if ok:
            try:
                send(code, data)
            except Exception:
                window.show_error("Revisa el código o solicita otro en NIDO ++.")
                return
            window.show_message("Comprueba en NIDO ++ la primera dirección de recepción antes de confirmar.")

import base64
import json
import re
import secrets
import socket
import weakref

from PyQt6.QtCore import QTimer
from PyQt6.QtWidgets import QApplication, QInputDialog, QLineEdit
from electrum import constants
from electrum.crypto import chacha20_poly1305_decrypt, chacha20_poly1305_encrypt
from electrum.plugin import BasePlugin, hook
from electrum.wallet import Standard_Wallet

VERSION = "0.2.0"
AAD = b"NIDO++ Connect v2"
AAD_ACK = b"NIDO++ Connect v2 ack"
ACK_TIMEOUT_MS = 10000
ACK_POLL_MS = 100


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
    return json.dumps([key, kind, address, network, VERSION]).encode()


def send(code, data):
    """Send the encrypted proposal. Returns a non-blocking socket, key and nonce for the receipt."""
    match = re.fullmatch(r"([0-9]{4,5})\.([A-Za-z0-9_-]{43})", code.strip())
    if not match or not 1024 <= int(match[1]) <= 65535:
        raise ValueError()
    key = base64.urlsafe_b64decode(match[2] + "=")
    if base64.urlsafe_b64encode(key).decode().rstrip("=") != match[2]:
        raise ValueError()
    nonce = secrets.token_bytes(12)
    packet = nonce + chacha20_poly1305_encrypt(
        key=key, nonce=nonce, associated_data=AAD, data=data)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Connected UDP socket: only datagrams from NIDO ++'s port are received.
        sock.connect(("127.0.0.1", int(match[1])))
        sock.setblocking(False)
        sock.send(packet)
    except Exception:
        sock.close()
        raise
    return sock, key, nonce


def acknowledged(key, nonce, packet):
    """True only for NIDO ++'s encrypted receipt bound to this request."""
    if not 12 < len(packet) <= 64:
        return False
    try:
        return chacha20_poly1305_decrypt(
            key=key, nonce=packet[:12], associated_data=AAD_ACK + nonce,
            data=packet[12:]) == b"ok"
    except Exception:
        return False


def receive(sock, key, nonce):
    """Non-blocking check. Returns True on a valid receipt, None while waiting."""
    while True:
        try:
            packet = sock.recv(128)
        except (BlockingIOError, InterruptedError):
            return None
        if acknowledged(key, nonce, packet):
            return True


class Plugin(BasePlugin):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.actions = weakref.WeakKeyDictionary()
        self.pending = {}
        from electrum.gui.qt.main_window import ElectrumWindow
        for window in QApplication.topLevelWidgets():
            if isinstance(window, ElectrumWindow) and hasattr(window, "tools_menu"):
                self.load_wallet(getattr(window, "wallet", None), window)

    @hook
    def load_wallet(self, wallet, window):
        if isinstance(wallet, Standard_Wallet) and window not in self.actions:
            action = window.tools_menu.addAction(f"NIDO ++ Connect {VERSION}…")
            action.triggered.connect(lambda: self.pair(window))
            self.actions[window] = action

    @hook
    def close_wallet(self, wallet):
        for window in list(self.actions):
            if window.wallet is wallet:
                self.stop(window)
                self.actions.pop(window).deleteLater()

    def on_close(self):
        for window in list(self.pending):
            self.stop(window)
        for action in self.actions.values():
            action.deleteLater()
        self.actions.clear()

    def stop(self, window):
        pending = self.pending.pop(window, None)
        if pending:
            timer, sock = pending
            timer.stop()
            timer.deleteLater()
            sock.close()
        action = self.actions.get(window)
        if action is not None:
            action.setEnabled(True)

    def pair(self, window):
        if window in self.pending:
            return
        try:
            data = proposal(window.wallet)
        except Exception:
            window.show_error("Cuenta no compatible con NIDO ++ Connect.")
            return
        code, ok = QInputDialog.getText(
            window, f"NIDO ++ Connect {VERSION}",
            "Solo usa el código de tu propia ventana de NIDO ++. Al aceptar compartirás "
            "la clave pública maestra, el tipo, la primera dirección y la red. "
            "Esto permite ver todo el historial de la cuenta.\nCódigo temporal",
            QLineEdit.EchoMode.Password)
        if not ok:
            return
        try:
            sock, key, nonce = send(code, data)
        except Exception:
            window.show_error("Revisa el código o solicita otro en NIDO ++.")
            return
        self.wait(window, sock, key, nonce)

    def wait(self, window, sock, key, nonce):
        """Wait for the receipt with a Qt timer so the interface never blocks."""
        timer = QTimer(window)
        remaining = [ACK_TIMEOUT_MS // ACK_POLL_MS]
        self.pending[window] = (timer, sock)
        action = self.actions.get(window)
        if action is not None:
            action.setEnabled(False)

        def check():
            remaining[0] -= 1
            try:
                result = receive(sock, key, nonce)
            except OSError:
                result = False
            if result is None and remaining[0] > 0:
                return
            self.stop(window)
            if result:
                window.show_message(
                    "NIDO ++ confirmó la recepción tras validar la red y la primera dirección. "
                    "Compruébala en NIDO ++ antes de confirmar.")
            else:
                window.show_error(
                    "NIDO ++ no confirmó la recepción en 10 segundos. Comprueba que la red y la "
                    "cuenta coincidan, que NIDO ++ siga abierto o solicita otro código.")

        timer.timeout.connect(check)
        timer.start(ACK_POLL_MS)

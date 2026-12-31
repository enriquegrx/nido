"""Offline Electrum 4.9 Qt test. Run only via the isolated Rust integration test."""
import os
import secrets
import sys
import tempfile
import time
import traceback
from pathlib import Path

assert os.environ["QT_QPA_PLATFORM"] == "offscreen"
root = tempfile.TemporaryDirectory()
os.environ["HOME"] = root.name
from electrum import constants, util, version
from electrum.simple_config import SimpleConfig
from electrum.wallet import create_new_wallet
from electrum.plugin import Plugins
from electrum.daemon import Daemon
from electrum.gui.qt import ElectrumGui
from electrum.gui.qt.main_window import ElectrumWindow
from PyQt6.QtWidgets import QApplication, QInputDialog
from PyQt6.QtCore import QTimer


def run():
    assert version.ELECTRUM_VERSION == "4.9.0"
    constants.BitcoinRegtest.set_as_network()
    util.create_and_start_event_loop()
    config = SimpleConfig(dict(electrum_path=root.name, regtest=True, offline=True, check_updates=False))
    assert Path(config.path).is_relative_to(root.name)
    plugins = Plugins(config, "qt")
    daemon = Daemon(config, listen_jsonrpc=False, start_network=False)
    gui = ElectrumGui(config=config, daemon=daemon, plugins=plugins)
    # Test trust anchor lives in this process only. Keep real ZIP signature verification.
    salt = secrets.token_bytes(32)
    key = plugins.derive_privkey(secrets.token_hex(32), salt)
    plugins.get_pubkey_bytes = lambda: (key.get_public_key_bytes(), salt)
    metadata = plugins.read_manifest(os.path.abspath(sys.argv[1]))
    plugins.add_external_plugin_metadata(metadata)
    assert not plugins.is_authorized(metadata.name)
    plugins.authorize_plugin(metadata.name, key)
    assert plugins.is_authorized(metadata.name)
    plugin = None
    print("ZIP OK", flush=True)
    for kind in ("segwit", "standard"):
        path = str(Path(root.name) / kind)
        password = secrets.token_hex(16)
        create_new_wallet(path=path, password=password, config=config, seed_type=kind)
        wallet = daemon.load_wallet(path, password)
        assert wallet.storage.is_encrypted()
        window = ElectrumWindow(gui, wallet)
        gui.windows.append(window)
        if plugin is None:
            plugin = plugins.enable(metadata.name)
        action = plugin.actions[window]
        assert action in window.tools_menu.actions()
        print("MENU OK", flush=True)
        code = sys.stdin.readline().strip()
        if not code:
            return
        def answer(accept):
            dialog = QApplication.activeModalWidget()
            assert isinstance(dialog, QInputDialog)
            dialog.setTextValue(code)
            if accept:
                dialog.accept()
            else:
                dialog.reject()

        messages = []
        window.show_message = lambda *args: messages.append(True)
        window.show_error = lambda *args: messages.append(False)
        QTimer.singleShot(0, lambda: answer(False))
        action.trigger()
        assert not messages
        QTimer.singleShot(0, lambda: answer(True))
        action.trigger()
        # 0.2.0 waits for the encrypted receipt with a QTimer; the dialog has already returned.
        assert not messages and window in plugin.pending
        print("SENT", flush=True)
        deadline = time.monotonic() + 15
        while not messages:
            assert time.monotonic() < deadline
            QApplication.processEvents()
            time.sleep(0.02)
        assert messages == [True] and window not in plugin.pending
        print("ACK OK", flush=True)


try:
    run()
except BaseException:
    traceback.print_exc()
    root.cleanup()
    os._exit(1)
root.cleanup()
os._exit(0)

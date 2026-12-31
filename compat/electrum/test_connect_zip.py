"""Load the packaged plugin with Electrum's importer and simulated Qt windows."""
import runpy
import sys
from pathlib import Path
from unittest.mock import MagicMock

loader = runpy.run_path(sys.argv[1])["MemoryZipImporter"]
for name in ("PyQt6", "PyQt6.QtCore", "PyQt6.QtWidgets","electrum", "electrum.plugin",
             "electrum.wallet", "electrum.crypto", "electrum.gui",
             "electrum.gui.qt", "electrum.gui.qt.main_window"):
    sys.modules[name] = MagicMock()


class Window:
    pass


class Wallet:
    pass


sys.modules["electrum.plugin"].hook = lambda f: f
sys.modules["electrum.plugin"].BasePlugin = object
sys.modules["electrum.gui.qt.main_window"].ElectrumWindow = Window
sys.modules["electrum.wallet"].Standard_Wallet = Wallet
window = Window()
window.wallet = Wallet()
window.tools_menu = MagicMock()
sys.modules["PyQt6.QtWidgets"].QApplication.topLevelWidgets.return_value = [window]
loader(Path(sys.argv[2]).read_bytes(), root_name="plugin_test", prefix="nido_connect").install()
from plugin_test.qt import Plugin

plugin = Plugin()
plugin.load_wallet(window.wallet, window)
window.tools_menu.addAction.assert_called_once()
plugin.close_wallet(window.wallet)
assert not plugin.actions
print("Electrum MemoryZipImporter + simulated Qt lifecycle OK")

<p align="center">
  <img src="assets/nido-512.png" alt="Nido" width="160">
</p>

<h1 align="center">Nido</h1>

<p align="center">
  <strong>Nido 1.6.0 for Sparrow Wallet and Electrum.</strong><br>
  A <a href="https://semillabitcoin.com">Semilla Bitcoin</a> project · <a href="README.md">Español</a>
</p>

---

## Nido 1.6.0 · macOS contribution

Click the status to inspect pending wallets. Overview keeps the map and network path together. System links to VPN, clients and storage. Detailed traffic charts remain in Node.

[1.5.1 changes](docs/nido-1.5.1.md) · Screenshots from the 1.5 series.

This development branch brings Sparrow and Electrum together on one Mac. The version identifies this contribution. Semilla Bitcoin publishes its own releases separately.

![Nido overview with peer countries, Tor exits and client status](docs/imagenes/1.5/resumen.png)

| View | Why it matters |
|---|---|
| **Overview · 5** | Distinguish client connectivity, header sync and wallet scans to investigate missing history. |
| **Explorer · 6** | Inspect known transactions and block headers without sending a transaction ID to a public service. |
| **Portfolio · 7** | Group accounts by device, count shared outputs once, browse the calendar and export CSV or Excel XML. |
| **System · 8** | Check VPN and Tor, manage per-session protocol grants, check vaults and monitor resources. Fortress and protected startup are opt-in. |

![Expanded peer and Tor exit map](docs/imagenes/1.5/mapa.png)

*These images use simulated data. Routes are grouped by country and the origin is symbolic.*

| Node · chain, traffic and peers | Wallets · balance and scan progress |
| --- | --- |
| [![Node and peer connections](docs/imagenes/1.5/nodo.png)](docs/imagenes/1.5/nodo.png) | [![Wallet history and scan status](docs/imagenes/1.5/wallets.png)](docs/imagenes/1.5/wallets.png) |

[Seven screenshots, design rationale and testing instructions in Spanish](docs/nido-1.5.md)

[Audit findings and changes on this branch (Spanish)](docs/revision-mejoras.md)

Without a node of its own, Sparrow asks public servers and shows them your addresses and your
transactions. Nido avoids that: it runs on your computer, Sparrow connects to it as if it were
Bitcoin Core, and Nido finds your transactions on the Bitcoin network without telling anyone
which ones are yours.

Nido is not a full node: it neither downloads nor validates the whole chain. It is a bridge until
you have your own, without giving up privacy.

> **Beta.** Nido is under active development. Use it with small amounts and always keep your
> seed: your keys live in Sparrow, not in Nido.

## How it works

- **Compact block filters ([BIP 157/158](https://github.com/bitcoin/bips/blob/master/bip-0158.mediawiki)).**
  Nido downloads the chain's headers and a filter that summarizes each block, the same for
  everyone. With them it works out, on your computer, which blocks hold something of yours, and
  downloads only those.
- **Built-in Tor.** By default, your wallets' blocks and the transactions you send go out through
  Tor, which ships inside Nido. No node can link what you ask for to your IP. If you always use a
  VPN, you can choose to download blocks in the clear, which is faster; transactions still go out
  through Tor.
- **Tor exit flags.** For an active public connection, Nido gets the circuit's last relay
  from Arti and looks up its approximate country on your computer using the IPFire data
  bundled with Tor. Nido serves the flag icons locally. The country lookup makes no external
  request. Onion destinations have no exit relay. With an external proxy, the route is shown
  as unverified. [Country data source](https://www.ipfire.org/location/)
- **Tails and Whonix.** When the system already sends everything through Tor, Nido detects it and
  uses that Tor for everything. On Tails it offers to keep its data in the Persistent Folder.
- **Sparrow talks to Nido as it does to Bitcoin Core.** Nido answers the RPC calls Sparrow uses:
  importing descriptors, balances and history, sending transactions (RBF included).
- **Your keys never leave Sparrow.** Nido only knows your public descriptors.

## What you can do

- Use several wallets at once, multisig included, and scan them in parallel.
- Switch between mainnet, testnet4 and signet from the app. Each network keeps its data apart.
- Encrypt what Nido knows about your wallets with a password.
- Keep the filters on disk, so a new wallet is scanned without downloading them again.
- Download an anonymous log to report bugs, without your wallets or your IP.

## Install

Download the latest version from the
[releases](https://git.semillabitcoin.com/semillabitcoin/nido/releases) page:

| System | File |
|---|---|
| Linux | `.AppImage` (any distribution) or `.deb` (Debian, Ubuntu) |
| Windows | `Nido_x.y.z_x64-setup.exe` |
| macOS | `.dmg` (Apple Silicon and Intel) |

The installers are not signed yet: Windows and macOS warn you the first time you open Nido. On
macOS, open it with right-click → Open.

Future GitHub release tags will include Rust inventories and a verifiable SHA-256 manifest. [Verify a distribution (Spanish)](docs/procedencia.md).

### Debian service

A fresh service installation listens on `127.0.0.1:8335` on mainnet. Wallet blocks
and transaction broadcasts use built-in Tor. Headers and compact filters use direct
connections. On upgrades with local settings, review `NIDO_LISTEN_PORT` and
`NIDO_EXTRA_ARGS` in `/etc/default/nido`. Update Sparrow if you change the RPC port.

Up to Semilla 0.1.3, the service used port 8332 without Tor. Upgrading replaces an unmodified
`/etc/default/nido` with the new defaults. If you edited the file and choose to keep it when
`dpkg` asks, compare it with `/etc/default/nido.dpkg-dist` before changing the port or enabling Tor.

## Overview and diagnostics

The window opens on **Overview**. Press **5** to return to it. Shortcuts **1** to **4** keep their previous meaning. The eye button or **O** switches private view.

- Select a country flag and zoom in with **+**. Filter Bitcoin peers and Tor exits separately. Approximate locations are rendered offline with [Natural Earth](https://www.naturalearthdata.com/about/terms-of-use/) map data. Unknown addresses never trigger an online location lookup.
- **Privacy center → Run diagnostics** reviews headers, observed TCP routes, Tor, tunnel DNS when verifiable, local client process names and FSKit mounts. A sample can miss brief connections and cannot prove the path of every packet. macOS reports TCP latency when available. Peer uptime, reconnects, filter rate, session events and storage usage appear below the map.
- **Wallets → Why is my balance missing?** checks scan coverage, pending blocks and address ranges. History is complete only within the scanned ranges. Time estimates require observed progress. The scanner can retry after a stall without clearing saved progress and waits if the required VPN is missing.
- **Node → Startup and security** offers optional generic macOS alerts and a screen lock on sleep or system lock, enabled by default for encrypted wallets.
- **Node → Encrypted settings backup** saves a password-protected `.nido` file to Downloads. Use 12 or more characters. Verify and review the current network, saved nodes, ports, Tor, VPN and window preferences for manual recovery. Wallets, keys, passwords and macOS grants are excluded.

### Multiple Electrum wallets

In **Connections → Configure Electrum → Add another wallet**, enter an optional name and that account’s master public key. Compare receiving address 0 with Electrum, check the confirmation only if they match and select **Pair account and start scan**. Repeat for each supported single-signature account. The list shows separate progress, scan details and rename actions. All accounts share the same local server. A single connection can serve several wallets.

## Startup and security on macOS

Under **Node → Startup and security**, choose hidden launch at login, reduced polling when hidden, an idle timeout and optional Touch ID. Encrypted wallets still need their password after startup. Once they are open, the desktop can lock separately after five minutes by default. Local clients keep working. To end the session, shut down Nido from the menu bar. Touch ID reopens the locked window without storing your wallet password.

Choose **Proton VPN** or **Mullvad VPN** and enable **Require selected VPN** to bind outbound peers, embedded Tor and DNS to that provider's interface. Changing the provider or policy restarts the service. Mullvad requires its official CLI and a status report identifying the tunnel. There is no fallback to another provider. External traffic pauses when the tunnel is unavailable. External SOCKS proxies are incompatible. Local wallet clients remain reachable. Check **Node** for aggregate inbound traffic and observed peer history in memory. Private mode clears the history.

**Signed updates** verifies downloads and offers opt-in installation at shutdown where the user owns the installation and has write access. Managed installations require an administrator. See the [release channel guide in Spanish](docs/actualizaciones-macos.md).

## Connect Sparrow

1. Open Nido. The first time, it asks where to download blocks from and whether to protect your
   wallets with a password.
2. Go to Nido's desktop 3 ("connect"): the URL, user and password are there.
3. In Sparrow, open **Preferences → Server**, choose **Bitcoin Core** and paste them.
4. Open your wallets in Sparrow. Nido scans them, and Sparrow shows the balance and history when
   it is done.

| Network | Default port |
|---|---|
| mainnet | 8335 |
| testnet4 | 48335 |
| signet | 38335 |

The ports differ from Bitcoin Core's, so both can run side by side.
If another application or user session occupies the port, Nido Desktop picks an available one and remembers it for that network. In Sparrow, use the URL shown on the Connect screen.

## Connect Electrum Desktop

Nido’s optional Electrum server listens on this computer. It serves transaction history for
the Bitcoin accounts you pair with Nido. Electrum holds the private keys and signs transactions.

1. Open Nido and Electrum on the same Bitcoin network. In Nido, go to desktop **3 → Connect →
   Electrum** and select **Enable Electrum server**.
2. In Electrum, open **Wallet → Information**. Copy the account’s **master public key** and
   paste it into Nido. Use the address type shown by Electrum. With automatic selection Nido
   recognizes SegWit keys by their prefix and uses Legacy for `xpub` and `tpub`.
3. Select **Preview first address**. In Electrum’s **Addresses** tab, compare receiving address 0 of that account. If it matches, check the confirmation and select **Pair account and start scan**. Nido scans both the receiving and change branches. You can follow
   progress on desktop **1 → Wallets**. For an existing account, let the historical scan finish.
4. In Electrum, open **Tools → Network → Server**, choose **Connect only to a single server**
   and enter the address displayed by Nido, for example `127.0.0.1:50001:t` on mainnet.
   The `t` selects a local TCP connection. Sparrow uses a separate RPC port.

The server supports deterministic single-signature Legacy, nested SegWit and native SegWit
accounts. It accepts `xpub`, `ypub` and `zpub`, or `tpub`, `upub` and `vpub` on test networks.
Pair each account separately. Multisig, 2FA, Lightning, old-style Electrum keys and lists of
individual addresses are outside the scope of this implementation. If your account uses
addresses beyond the scanned range, extend the account’s range in **Wallets**. The server only
accepts loopback connections from this computer. Local applications can query the paired
accounts while the server is enabled and Nido is unlocked. In **Only my node** mode, if your
pruned node has discarded the block containing an older payment, Nido cannot supply its
inclusion proof to Electrum.

## Transaction activity

Open **4 → Activity** to see transactions on the selected network while using Electrum or
Sparrow. The origin shows whether Electrum or the Bitcoin Core RPC submitted the transaction to
Nido, or a Nido wallet detected it during a scan. **Relayed** means Nido’s relay accepted the submission.
Confirmations appear when the transaction is included in a block.

Select a row to see inputs, outputs, identified change, the fee in sats and the fee rate in
sat/vB. “Unrecognized by Nido” means none of the paired wallets recognizes that output. When a
retry has a different origin or result, its time and status also appear in the details. Some
values are available only when Nido knows the previous outputs. **Hide activity** or
the **O** key enables private view. This tab is read-only.

Each row displays the known confirmation count. Open a payment, enter a confirmation target
and choose **Save alert**. The alert stays active while Nido runs on this network, including
when you use another window. Once it reaches its target, a generic alert appears in the top bar.
The desktop app also requests the operating system’s attention. You can dismiss alerts from Activity.
Closing the service or removing a wallet clears the alerts. If a payment is replaced, its alert
changes to **Payment replaced**. Open **Replaced by** to follow the new spend and set its own
alert, or **Replaces** to view a previous payment.

## Connect your Bitcoin node

On desktop 2, open **Peers**, choose **Only my node** and enter the host or IP address
of your node and its P2P port (8333 on mainnet). Choose **Test connection** to check the
network and compact filter support. Saving restarts Nido. Headers, filters, blocks and
transactions now use that node. If the node disconnects, Nido waits and retries. Each
Bitcoin network keeps its own setting. **Prefer my node** tries that destination first for headers and filters and allows public peers. The same panel lets you add, edit and remove saved destinations.

### Fee estimates from your Bitcoin Core node

On **2 → Peers**, enable RPC fee estimates for the selected network. Enter the loopback address
and RPC port of Core (8332 on mainnet) and the absolute path to its `.cookie` file. Alternatively,
start Nido with `NIDO_CORE_RPC_USER` and `NIDO_CORE_RPC_PASSWORD` and select environment
credentials. For a remote Core node, use an SSH tunnel with a local endpoint. The panel displays
sat/vB for targets of 2, 6 and 12 blocks. The Electrum bridge serves the requested target. When
Core has insufficient observations, the estimate is unavailable. **Only my node** has its own
P2P settings. The Electrum bridge advertises a fixed relay minimum of 1 sat/vB, so a client
applying that minimum may choose a higher rate than the estimate from Core.

## Build

Nido is written in Rust (2024 edition). The server, web interface included, is the `neutrino`
binary:

```sh
cargo build --release
target/release/neutrino --app --network signet
```

For a CLI service set `NIDO_RPC_PASSWORD`. Behind a trusted reverse proxy add `--rpc-host name:port` for the external HTTP authority used by clients.

It opens the interface in the browser. `target/release/neutrino --help` lists every option.

The desktop app (`app/`) is a [Tauri](https://tauri.app) window that runs `neutrino` behind the
scenes. On a Mac, `scripts/build-macos-dmg.sh` builds the `.dmg`.

### Tests

```sh
cargo test           # unit tests
scenarios/run.sh     # end-to-end scenarios on regtest, Sparrow included
```

The scenarios need Bitcoin Core in `bin/` (see `scenarios/run.sh`).

## Layout

| Folder | What it holds |
|---|---|
| `src/` | The server: Bitcoin Core compatible RPC, filter scanning, Tor, encryption |
| `src/ui/` | The web interface |
| `app/` | The desktop app (Tauri) |
| `scenarios/`, `scripts/` | End-to-end tests on regtest and signet |
| `docs/` | Spec of the calls Sparrow uses, and sync measurements |
| `packaging/` | Packaging for Linux, macOS and Windows |

## Thanks to

Nido builds on [Kyoto](https://github.com/2140-dev/kyoto) (a BIP 157/158 light client),
[BDK](https://bitcoindevkit.org) and [Arti](https://gitlab.torproject.org/tpo/core/arti) (Tor in
Rust). It uses a Kyoto fork with changes still to be proposed upstream.

## License

[MIT](LICENSE) © Semilla Bitcoin. The licenses of the dependencies are in
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).

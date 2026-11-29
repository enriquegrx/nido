<p align="center">
  <img src="assets/nido-512.png" alt="Nido" width="160">
</p>

<h1 align="center">Nido</h1>

<p align="center">
  <strong>Tu compañero de Sparrow Wallet: privacidad sin tener que montar un nodo.</strong><br>
  Un proyecto de <a href="https://semillabitcoin.com">Semilla Bitcoin</a> · <a href="README.en.md">English</a>
</p>

---

Sin un nodo propio, Sparrow consulta servidores públicos y les enseña tus direcciones y tus
transacciones. Nido lo evita: corre en tu ordenador, Sparrow se conecta a él como si fuera un
Bitcoin Core, y Nido busca tus transacciones en la red de Bitcoin sin decirle a nadie cuáles
son tuyas.

Nido no es un nodo completo: no descarga ni valida toda la cadena. Es un puente hasta que tengas
el tuyo, sin sacrificar privacidad.

> **Beta.** Nido está en desarrollo activo. Úsalo con cantidades pequeñas y guarda siempre tu
> semilla: tus claves viven en Sparrow, no en Nido.

## Cómo funciona

- **Filtros compactos de bloques ([BIP 157/158](https://github.com/bitcoin/bips/blob/master/bip-0158.mediawiki)).**
  Nido descarga las cabeceras de la cadena y unos filtros que resumen cada bloque, iguales para
  todo el mundo. Con ellos sabe, en tu ordenador, qué bloques tienen algo tuyo, y solo descarga
  esos.
- **Tor integrado.** Por defecto, los bloques de tus wallets y las transacciones que envías salen
  por Tor, que va dentro de Nido. Ningún nodo puede relacionar lo que pides con tu IP. Si siempre
  usas una VPN, puedes elegir bajar los bloques en claro, que es más rápido; las transacciones
  siguen saliendo por Tor.
- **Tails y Whonix.** Si el sistema ya envía todo por Tor, Nido lo detecta y usa ese Tor para
  todo. En Tails ofrece guardar sus datos en la carpeta persistente.
- **Sparrow habla con Nido como con Bitcoin Core.** Nido responde a las llamadas RPC que Sparrow
  usa: importar descriptores, ver saldos e historial, enviar transacciones (también con RBF).
- **Tus claves nunca salen de Sparrow.** Nido solo conoce tus descriptores públicos.

## Qué puedes hacer

- Usar varias wallets a la vez, también multifirma, y escanearlas en paralelo.
- Cambiar entre mainnet, testnet4 y signet desde la propia app. Cada red guarda sus datos aparte.
- Cifrar con una contraseña lo que Nido sabe de tus wallets.
- Guardar los filtros en disco para que una wallet nueva se escanee sin volver a descargarlos.
- Descargar un registro anónimo para reportar fallos, sin tus wallets ni tu IP.

## Instalar

Descarga la última versión desde la página de
[versiones](https://git.semillabitcoin.com/semillabitcoin/nido/releases):

| Sistema | Fichero |
|---|---|
| Linux | `.AppImage` (cualquier distribución) o `.deb` (Debian, Ubuntu) |
| Windows | `Nido_x.y.z_x64-setup.exe` |
| macOS | `.dmg` (Apple Silicon e Intel) |

Los instaladores todavía no están firmados: Windows y macOS te avisarán la primera vez que lo
abras. En macOS, abre Nido con clic derecho → Abrir.

### Servicio Debian

El paquete `nido` para servidores (`packaging/deb`) corre Nido como servicio de systemd, sin
ventana. Escucha en `127.0.0.1:8335` en mainnet y manda los bloques de las wallets y las
transacciones solo por su propio Tor (`--tor`); las cabeceras y los filtros llegan de la red
pública. Sus ajustes están en `/etc/default/nido`.

Hasta la 0.1.3 escuchaba en el puerto 8332 y sin Tor. Al actualizar, si nunca editaste
`/etc/default/nido`, se cambia solo por el nuevo: cambia también el puerto en Sparrow. Si lo
editaste, `dpkg` te pregunta; si te quedas con el tuyo, sigue igual y los valores nuevos
quedan en `/etc/default/nido.dpkg-dist`.

## Conectar Sparrow

1. Abre Nido. La primera vez te pregunta por dónde bajar los bloques y si quieres proteger tus
   wallets con una contraseña.
2. Ve al escritorio 3 («conectar») de Nido: ahí están la URL, el usuario y la contraseña.
3. En Sparrow, abre **Preferencias → Servidor**, elige **Bitcoin Core** y pega esos datos.
4. Abre tus wallets en Sparrow. Nido las escanea y Sparrow muestra el saldo y el historial al
   terminar.

| Red | Puerto |
|---|---|
| mainnet | 8335 |
| testnet4 | 48335 |
| signet | 38335 |

Los puertos son distintos de los de Bitcoin Core para que los dos puedan convivir.

## Compilar

Nido está escrito en Rust (edición 2024). El servidor, con la interfaz web incluida, es el binario
`neutrino`:

```sh
cargo build --release
target/release/neutrino --network signet
```

Abre la interfaz en el navegador. `target/release/neutrino --help` muestra todas las opciones.

La app de escritorio (`app/`) es una ventana [Tauri](https://tauri.app) que arranca `neutrino` por
detrás. En un Mac, `scripts/build-macos-dmg.sh` genera el `.dmg`.

### Tests

```sh
cargo test           # tests unitarios
scenarios/run.sh     # escenarios de extremo a extremo en regtest, también con Sparrow
```

Los escenarios necesitan Bitcoin Core en `bin/` (ver `scenarios/run.sh`).

## Estructura

| Carpeta | Qué contiene |
|---|---|
| `src/` | El servidor: RPC compatible con Bitcoin Core, escaneo con filtros, Tor, cifrado |
| `src/ui/` | La interfaz web |
| `app/` | La app de escritorio (Tauri) |
| `scenarios/`, `scripts/` | Tests de extremo a extremo en regtest y signet |
| `docs/` | Especificación de las llamadas que usa Sparrow y mediciones de sincronización |
| `packaging/` | Empaquetado para Linux, macOS y Windows |

## Gracias a

Nido se apoya en [Kyoto](https://github.com/2140-dev/kyoto) (cliente ligero BIP 157/158), en
[BDK](https://bitcoindevkit.org) y en [Arti](https://gitlab.torproject.org/tpo/core/arti) (Tor en
Rust). Usa un fork de Kyoto con cambios pendientes de proponer upstream.

## Licencia

[MIT](LICENSE) © Semilla Bitcoin. Las licencias de las dependencias están en
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).

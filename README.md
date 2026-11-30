<p align="center">
  <img src="assets/nido-512.png" alt="Nido" width="160">
</p>

<h1 align="center">Nido</h1>

<p align="center">
  <strong>Tu compañero de Sparrow Wallet: privacidad sin tener que montar un nodo.</strong><br>
  Un proyecto de <a href="https://semillabitcoin.com">Semilla Bitcoin</a> · <a href="README.en.md">English</a>
</p>

---

[Hallazgos y cambios de esta rama](docs/revision-mejoras.md)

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

Los futuros tags de GitHub incluirán inventarios Rust y un manifiesto SHA-256 verificable. [Verificar una distribución](docs/procedencia.md).

### Servicio Debian

Una instalación nueva del paquete de servicio escucha en `127.0.0.1:8335` en mainnet.
Usa Tor integrado para los bloques de las wallets y las transacciones. Las cabeceras y
los filtros se descargan directamente. Si actualizas una instalación con ajustes propios,
revisa `/etc/default/nido`, en particular `NIDO_LISTEN_PORT` y `NIDO_EXTRA_ARGS`.
Si cambias el puerto, actualiza también la conexión de Sparrow.

## Diseño y conexiones

Abre **▦ Cambiar diseño** en la barra superior o entra en **Nido → Apariencia**. Puedes elegir **Actual**, **Carteras primero**, **Terminal clásica** o **Monitor de nodo** mientras el servicio sigue funcionando. La app de escritorio recuerda el diseño para todas las redes. El tema de colores se cambia por separado.

En **Wallets** y **Conectar**, el indicador cuenta las sesiones abiertas del protocolo Electrum. Muestra el nombre de la aplicación cuando esta se identifica. Para clientes que usan la RPC de Bitcoin Core, como Sparrow en modo Bitcoin Core, muestra cuánto tiempo ha pasado desde la última consulta externa. Nido puede seguir escaneando una cartera guardada después de cerrar su aplicación.

En **Wallets → Estado** y en **Nido** puedes ver si Arti está arrancando, está listo o tiene conexiones activas. Las banderas muestran el país aproximado de los relés de salida en uso según la base que incluye Nido. Un destino `.onion` no utiliza relé de salida. Si usas un proxy externo, Nido indica que desconoce su ruta. La vista privada oculta los clientes y los países.

## Conectar Sparrow

1. Abre Nido. La primera vez te pregunta por dónde bajar los bloques y si quieres proteger tus
   wallets con una contraseña.
2. En Nido, abre **3 → Conectar → Sparrow** y copia la URL, el usuario y la contraseña.
3. En Sparrow, abre **Preferencias → Servidor**, elige **Bitcoin Core** y pega esos datos.
4. Abre tus wallets en Sparrow. Nido las escanea y Sparrow muestra el saldo y el historial al
   terminar.

| Red | Puerto predeterminado |
|---|---|
| mainnet | 8335 |
| testnet4 | 48335 |
| signet | 38335 |

Los puertos son distintos de los de Bitcoin Core para que los dos puedan convivir.
Si otra aplicación o sesión de usuario ocupa el puerto, Nido de escritorio elige uno libre y lo recuerda para esa red. En Sparrow usa la URL que aparece en «conectar».

## Conectar Electrum de escritorio

El servidor Electrum integrado es opcional y escucha en este ordenador. Permite consultar las
transacciones de las cuentas Bitcoin que emparejes con Nido. El cliente Electrum conserva las
claves privadas y firma las transacciones.

1. Abre Nido y Electrum en la misma red Bitcoin. En Nido, ve al escritorio **3 → Conectar → Electrum**
   y pulsa **Activar servidor Electrum**.
2. En Electrum, abre **Cartera → Información**. Copia la **clave pública maestra** de tu cuenta
   y pégala en Nido. Usa el tipo de dirección que muestra Electrum. Nido reconoce las cuentas
   SegWit por el prefijo de su clave y asume Legacy para `xpub` o `tpub` si dejas la selección automática.
3. Pulsa **Ver primera dirección**. En la pestaña **Direcciones** de Electrum, coteja la dirección de recepción del índice 0 de esa cuenta. Si coincide, pulsa **Emparejar cuenta**. Nido escanea las ramas de recepción y cambio. Puedes consultar el
   progreso en el escritorio **1 → Wallets**. Para cuentas antiguas, espera a que termine el escaneo.
4. En Electrum, abre **Herramientas → Red → Servidor**, selecciona **Conectar solo a un único
   servidor** e introduce la dirección que muestra Nido, por ejemplo `127.0.0.1:50001:t` en
   mainnet. La `t` indica TCP local. El puerto es independiente del RPC de Sparrow.

Se admiten cuentas deterministas de firma única Legacy, SegWit anidado y SegWit nativo. Las
claves públicas admitidas son `xpub`, `ypub`, `zpub` y, en redes de prueba, `tpub`, `upub` y
`vpub`. Repite el emparejamiento para cada cuenta. Las carteras multifirma, 2FA, Lightning,
las claves del Electrum antiguo y las listas de direcciones sueltas quedan fuera de esta
implementación. Si una cuenta tiene direcciones más allá del intervalo escaneado, amplía el
rango de esa cuenta en **Wallets**. El servidor solo acepta conexiones de bucle local de este
equipo. Las aplicaciones locales pueden consultar las cuentas emparejadas mientras el servidor
esté activo y Nido esté desbloqueado. En el modo **Solo mi nodo**, si tu nodo podado ya descartó
el bloque de un pago antiguo, Nido no podrá entregar a Electrum la prueba de inclusión de ese pago.

## Actividad de transacciones

En **4 → Actividad** puedes consultar las transacciones de la red seleccionada mientras usas
Electrum o Sparrow. El origen indica si el envío llegó a Nido por Electrum o por el RPC de Bitcoin
Core, o si una cartera de Nido detectó la transacción durante el escaneo. **Retransmitida** indica
que el mecanismo de retransmisión de Nido aceptó el envío. Las confirmaciones se muestran cuando la transacción entra en un bloque.

Selecciona una fila para ver las entradas, salidas, cambio identificado, comisión en sats y tasa
en sat/vB. «Sin identificar por Nido» indica que ninguna cartera vinculada reconoce esa salida. Si un
reintento tiene otro origen o resultado, el detalle muestra también su fecha y estado. Algunos
datos solo están disponibles cuando Nido conoce las salidas anteriores.
**Ocultar actividad** o la tecla **O** activa la vista privada. La pestaña es de solo lectura.

Cada fila muestra el número de confirmaciones conocido. Para seguir un pago, ábrelo, elige el
objetivo de confirmaciones y pulsa **Guardar aviso**. Mientras Nido sigue abierto en esa red, el
aviso permanece activo incluso si usas otra ventana. Al alcanzar el objetivo aparece un aviso
genérico en la barra. En el escritorio también se solicita la atención del sistema. Puedes quitar
el aviso desde Actividad. Al cerrar el servicio o eliminar una cartera se borran los avisos.
Si el pago es reemplazado, su aviso cambia a **Pago reemplazado**. Abre **Reemplazada por** para
ver el gasto que lo sustituye y crearle su propio aviso. **Reemplaza a** vuelve al pago anterior.

## Conectar tu nodo Bitcoin

En el escritorio 2 de la app, abre **Peers**, selecciona **Solo mi nodo** e introduce
el nombre o la IP de tu nodo y su puerto P2P (8333 en mainnet). Pulsa **Probar conexión**
para comprobar la red y los filtros compactos. Al guardar, Nido se reinicia. Usará ese nodo
para cabeceras, filtros, bloques y transacciones. Si el nodo se desconecta, Nido esperará y
volverá a intentarlo. La selección se guarda por red. En **Preferir mi nodo**, Nido probará primero ese destino para cabeceras y filtros y podrá usar peers públicos. En ese panel también puedes añadir, editar y quitar destinos guardados.

### Comisiones de tu Bitcoin Core

En **2 → Peers** puedes activar la estimación por RPC para la red actual. Introduce la dirección
loopback y el puerto RPC de Core (8332 en mainnet) y selecciona la ruta absoluta de su archivo
`.cookie`. También puedes iniciar Nido con `NIDO_CORE_RPC_USER` y `NIDO_CORE_RPC_PASSWORD` y
elegir las credenciales del entorno. Para un Core en otro equipo, usa un túnel SSH con un extremo
local. La pantalla muestra sat/vB para objetivos de 2, 6 y 12 bloques y el puente Electrum sirve
la estimación para el objetivo solicitado. Cuando Core carece de observaciones suficientes, la
estimación figura como no disponible. La configuración P2P de **Solo mi nodo** es independiente.
El puente Electrum anuncia un mínimo de retransmisión fijo de 1 sat/vB. Un cliente que aplique
ese mínimo puede elegir una tasa superior a la estimada por Core.

## Compilar

Nido está escrito en Rust (edición 2024). El servidor, con la interfaz web incluida, es el binario
`neutrino`:

```sh
cargo build --release
target/release/neutrino --app --network signet
```

Para arrancar como servicio desde una terminal, define `NIDO_RPC_PASSWORD`. Si lo publicas tras un proxy de confianza, añade `--rpc-host nombre:puerto` con el destino HTTP visible para el cliente.

Abre la interfaz en el navegador. `target/release/neutrino --help` muestra todas las opciones.

La app de escritorio (`app/`) es una ventana [Tauri](https://tauri.app) que arranca `neutrino` por
detrás. En un Mac, `scripts/build-macos-dmg.sh` genera el `.dmg`.

### Tests

```sh
cargo test           # tests unitarios
scenarios/run.sh     # escenarios de extremo a extremo en regtest, también con Sparrow
node scripts/test-ui-panel-isolation.mjs  # fallos de paneles en Chrome o Chromium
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

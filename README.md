<p align="center">
  <img src="assets/nido-512.png" alt="Nido" width="160">
</p>

<h1 align="center">Nido</h1>

<p align="center">
  <strong>Nido 1.6.0 para Sparrow Wallet y Electrum</strong><br>
  Un proyecto de <a href="https://semillabitcoin.com">Semilla Bitcoin</a> · <a href="README.en.md">English</a>
</p>

---

## Nido 1.6.0 · Propuesta para macOS

El estado abre las carteras pendientes. Resumen conserva el mapa y la ruta de red. Sistema enlaza a VPN, clientes y almacenamiento. El tráfico detallado queda en Nodo.

[Cambios de la 1.5.1](docs/nido-1.5.1.md) · Capturas de la 1.6.0.

Esta rama reúne mejoras para usar Sparrow y Electrum en el mismo Mac. La versión corresponde a esta propuesta de desarrollo. Las publicaciones oficiales de Semilla Bitcoin mantienen su propio calendario.

![Panel de Nido con el mapa de peers, las salidas Tor y el estado de los clientes](docs/imagenes/1.6/resumen.png)

| Vista | Qué resuelve |
|---|---|
| **Resumen · 5** | Distingue la conexión del cliente, la altura de la cadena y el escaneo de cada cuenta. Ayuda a identificar por qué falta historial. |
| **Explorador · 6** | Consulta cabeceras y movimientos conocidos por el nodo sin enviar el TXID a un tercero. |
| **Patrimonio · 7** | Agrupa cuentas por dispositivo y cuenta una sola vez cada salida compartida. Incluye calendario, avisos y exportación CSV o Excel XML. |
| **Sistema · 8** | Reúne datos de la VPN, Tor, permisos por sesión, bóvedas y recursos. Fortaleza y el inicio protegido se activan expresamente. |

![Mapa ampliado con países de los peers y salidas Tor](docs/imagenes/1.6/mapa.png)

*Capturas con datos simulados. Las líneas representan agrupaciones por país. El origen es simbólico.*

| Nodo · cadena, tráfico y peers | Carteras · saldo y escaneo por cartera |
| --- | --- |
| [![Red y conexiones del nodo](docs/imagenes/1.6/nodo.png)](docs/imagenes/1.6/nodo.png) | [![Historial y progreso de cada cartera](docs/imagenes/1.6/wallets.png)](docs/imagenes/1.6/wallets.png) |

[Ver las siete capturas, el motivo de cada cambio y cómo probarlo](docs/nido-1.6.md)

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
- **Banderas de salida de Tor.** Con una conexión pública activa, Nido toma de Arti el último
  relé del circuito y consulta en tu equipo su país aproximado en la base IPFire incluida con
  Tor. Las banderas se sirven desde el propio Nido. Para mostrar el país no se consulta ningún
  servicio externo. Un destino `.onion` aparece sin salida. Con un proxy externo la ruta figura
  como no verificable. [Fuente de los datos de país](https://www.ipfire.org/location/)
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

En las versiones de Semilla hasta la 0.1.3, el servicio usaba el puerto 8332 y funcionaba sin Tor.
Si no has editado `/etc/default/nido`, al actualizar se aplican los valores nuevos. Si lo has
modificado y eliges conservarlo cuando lo pregunte `dpkg`, puedes comparar tu configuración con
`/etc/default/nido.dpkg-dist` antes de cambiar el puerto o activar Tor.

## Resumen y diagnóstico

**Resumen** se abre al entrar en la interfaz. Pulsa **5** para volver al panel. Las teclas **1** a **4** siguen abriendo Carteras, Nodo, Conexiones y Actividad. Con el botón del ojo o la tecla **O** puedes ocultar la información sensible de la ventana.

- Selecciona una bandera para centrar el mapa en un país y usa **+** para ampliarlo. Puedes filtrar peers y salidas de Tor. Las ubicaciones son aproximadas y se calculan localmente con el atlas de países y la [cartografía de Natural Earth](https://www.naturalearthdata.com/about/terms-of-use/). Una ubicación desconocida no genera ninguna consulta de geolocalización por Internet.
- **Centro de privacidad → Ejecutar diagnóstico** muestra el estado de la cadena, las conexiones TCP observadas, Tor, el DNS del túnel cuando se puede verificar, los procesos con sockets locales y los montajes FSKit de Sparrow Vault y Electrum Vault. Una muestra puede perder conexiones breves. El estado de la VPN no certifica el recorrido de cada paquete. La configuración de red solo cambia al confirmarlo en Ajustes.
- Consulta la latencia TCP si macOS la comunica, el tiempo conectado, las reconexiones observadas y la velocidad de los peers que sirven filtros. El almacenamiento se calcula por categoría en la red elegida. Los eventos del panel se conservan en memoria durante la sesión de la ventana.
- En **Carteras → ¿Por qué no veo mi saldo?** revisa la fecha de inicio, los rangos de direcciones y los bloques pendientes. El historial completo se limita a los rangos revisados. La previsión del tiempo de escaneo necesita varias muestras con avance. Nido puede reintentar un escaneo detenido conservando el progreso y espera si falta la VPN exigida.
- En **Nodo → Inicio y seguridad**, la opción de bloqueo al entrar en reposo o bloquear macOS está activada inicialmente para carteras cifradas. Los avisos nativos son opcionales. Informan de cambios de red, escaneos y actualizaciones sin incluir saldos ni identificadores.
- En **Nodo → Copia cifrada de ajustes** elige una contraseña independiente de 12 caracteres o más y guarda el archivo `.nido` en Descargas. **Verificar y consultar** permite comprobar la copia y leer los ajustes para volver a aplicarlos manualmente. Cubre la red actual, nodos guardados, puertos, Tor, VPN y preferencias de la ventana. Excluye las carteras, claves, contraseñas y autorizaciones de macOS. Guarda la contraseña por separado.

### Varias carteras de Electrum

En **Conexiones → Configurar Electrum → Añadir otra cartera**, escribe un nombre opcional y pega la clave pública maestra de esa cuenta. Comprueba en Electrum la dirección de recepción de índice 0 y marca la confirmación solo si coincide. Pulsa **Emparejar cuenta e iniciar escaneo**. Repite el proceso con cada cuenta compatible de firma única. La lista muestra un estado independiente, **Ver escaneo** y **Renombrar**. Las cuentas comparten el mismo servidor local. El número de sesiones de Electrum y el de cuentas emparejadas pueden ser distintos.

## Inicio y seguridad en macOS

En **Nodo → Ajustes de Nido → Inicio y seguridad** puedes configurar lo siguiente.

- **Iniciar Nido oculto al entrar en macOS** registra un agente para tu sesión. Instala Nido en `/Applications/Nido.app`. La primera apertura de las carteras cifradas sigue pidiendo la contraseña. Revísalo en Ítems de inicio si macOS requiere autorización. Desactivar la opción conserva el proceso actual y retira el agente de los siguientes inicios.
- **Bloquear por inactividad** protege la ventana tras 1, 3, 5, 10, 15 o 30 minutos, con 5 minutos por defecto si tienes contraseña. Puedes elegir Nunca o pulsar **Bloquear ahora**. Este bloqueo mantiene las carteras abiertas en el motor y permite las consultas de clientes autorizados. Para cerrar el motor elige **Apagar Nido** en la barra superior.
- **Touch ID** sirve para reabrir la ventana durante esa sesión tras el primer desbloqueo con contraseña. La confirmación es local, voluntaria y explícita. No se guarda la contraseña. Si Touch ID no está disponible, utiliza la contraseña de las carteras.
- **Ahorrar energía en segundo plano** reduce las consultas de la ventana oculta a una de estado cada 30 segundos. Una ventana bloqueada suspende las consultas. Los procesos de sincronización y el menú siguen en marcha.
- **Proveedor de VPN** permite elegir Proton VPN o Mullvad VPN. El valor inicial es Proton. Elige el que usas y activa **Exigir la VPN seleccionada** para limitar las salidas a su túnel. Al confirmar cualquiera de estos cambios, Nido reinicia el motor. No arranca ni configura el cliente de VPN. Para Mullvad se necesita la aplicación oficial y una versión de su herramienta de línea de comandos que devuelva la interfaz en `mullvad status --json`. Nido no elige otra VPN cuando falta la seleccionada. Usa sockets vinculados al túnel elegido para peers externos, Tor integrado y resolución de nombres. Si el túnel se pierde o cambia, cierra las conexiones protegidas y espera una ruta válida. Sin DNS del túnel puede usar direcciones IP y nodos .onion. El RPC, Electrum y el nodo local configurado pueden seguir usando el bucle local. Incompatible con un SOCKS externo. Este control solo se aplica a Nido y no sustituye al cortafuegos del sistema.

En **Nodo → Nodos de la red**, los gráficos muestran la velocidad media de recepción en 10 segundos y el volumen recibido por intervalos durante los últimos dos minutos de observación. Son totales de cabeceras, filtros y bloques. El historial conserva en memoria el país aproximado, la función y la duración observada de las conexiones, hasta 100 finalizadas. Se borra al salir, al bloquear la interfaz o al entrar en vista privada. Al volver tras una pausa larga se inicia una muestra nueva.

En **Nodo → Actualizaciones firmadas** puedes consultar el canal, activar las descargas verificadas y, si eres propietario de la instalación y tienes permisos, optar por instalar al apagar. En una cuenta estándar con una instalación administrada, un administrador debe aplicar la actualización. Consulta la [guía del canal firmado](docs/actualizaciones-macos.md).

## Conexiones y estado

Abre **Conexiones** con la tecla **3**. Puedes usar Sparrow y Electrum a la vez.
El panel separa la actividad de los clientes del progreso de cada escaneo en **Carteras** (tecla **1**).

- **Sparrow · RPC** muestra la última consulta de un cliente compatible con Bitcoin Core. Se considera reciente durante 60 segundos. El protocolo no identifica de forma fiable a la aplicación. La interfaz de Nido queda fuera del recuento.
- **Electrum** indica si el servidor local está activo, cuántas sesiones han negociado el protocolo y si hay alguna cuenta emparejada. Si hay consultas pendientes, revisa el escaneo en Carteras.
- **Tor** distingue entre estar listo y tener conexiones activas. En **Nodo** (tecla **2**) puedes ver las salidas observadas.
- **VPN** indica el estado en macOS y avisa si se observan conexiones TCP de Nido fuera del túnel. Es una muestra puntual. El bloqueo de las conexiones externas se configura por separado en **Inicio y seguridad**.

En macOS, cerrar la ventana con la X deja Nido en la barra superior. El icono verde indica que está al día, el ámbar indica que está arrancando o sincronizando y el rojo señala una incidencia. El candado indica que Nido está bloqueado. Abre el menú para ver el motivo, volver a la ventana o elegir **Apagar Nido**. El servicio actualiza el menú cada seis segundos, incluso con la ventana oculta. Después de 24 segundos sin datos aparece «Sin respuesta».

Para iniciar Nido en segundo plano al entrar en macOS, el agente de inicio del usuario puede ejecutar `/usr/bin/open -gj /Applications/Nido.app --args --start-hidden`. El icono permanece disponible. Si las carteras están cifradas, se mantienen bloqueadas hasta introducir la contraseña en la ventana de Nido. El inicio normal desde Finder sigue abriendo la ventana.

**Nodo** muestra la altura y el estado de la cadena en la franja superior. La lista de conexiones incluye el país aproximado de cada IP cuando figura en la base local. Estos países también aparecen junto al número de peers en **Carteras → Estado de Nido**. Cambian al actualizarse las conexiones y se ocultan en la vista privada. Las banderas de Tor indican las salidas y se muestran por separado.

En el detalle de una cartera, **Reescanear todo** lleva la tecla **R** en un recuadro. La tecla **4** abre **Actividad** y la tecla **T** cambia el tema. El tema Nido se utiliza en instalaciones nuevas. Las preferencias de tema anteriores se conservan.

## Conectar Sparrow

1. Abre Nido. La primera vez te pregunta por dónde bajar los bloques y si quieres proteger tus
   wallets con una contraseña.
2. Abre **Conexiones → Configurar Sparrow** para consultar la URL, el usuario y la contraseña.
3. En Sparrow, abre **Preferencias → Servidor**, elige **Bitcoin Core** y pega esos datos.
4. Abre tus wallets en Sparrow. Nido las escanea y Sparrow muestra el saldo y el historial al
   terminar.

| Red | Puerto predeterminado |
|---|---|
| mainnet | 8335 |
| testnet4 | 48335 |
| signet | 38335 |

Los puertos son distintos de los de Bitcoin Core para que los dos puedan convivir.
Si otra aplicación o sesión de usuario ocupa el puerto, Nido de escritorio elige uno libre y lo recuerda para esa red. En Sparrow usa la URL que aparece en «Conexiones».

## Conectar Electrum de escritorio

El servidor Electrum integrado es opcional y escucha en este ordenador. Permite consultar las
transacciones de las cuentas Bitcoin que emparejes con Nido. El cliente Electrum conserva las
claves privadas y firma las transacciones.

1. Abre Nido y Electrum en la misma red Bitcoin. En Nido, ve al escritorio **3 → Conexiones → Configurar Electrum**
   y pulsa **Activar servidor Electrum**.
2. En Electrum, abre **Cartera → Información**. Copia la **clave pública maestra** de tu cuenta
   y pégala en Nido. Usa el tipo de dirección que muestra Electrum. Nido reconoce las cuentas
   SegWit por el prefijo de su clave y asume Legacy para `xpub` o `tpub` si dejas la selección automática.
3. Pulsa **Verificar primera dirección**. En la pestaña **Direcciones** de Electrum, coteja la dirección de recepción del índice 0 de esa cuenta. Si coincide, marca la confirmación y pulsa **Emparejar cuenta e iniciar escaneo**. Nido escanea las ramas de recepción y cambio. Puedes consultar el
   progreso en el escritorio **1 → Carteras**. Para cuentas antiguas, espera a que termine el escaneo.
4. En Electrum, abre **Herramientas → Red → Servidor**, selecciona **Conectar solo a un único
   servidor** e introduce la dirección que muestra Nido, por ejemplo `127.0.0.1:50001:t` en
   mainnet. La `t` indica TCP local. El puerto es independiente del RPC de Sparrow.

Se admiten cuentas deterministas de firma única Legacy, SegWit anidado y SegWit nativo. Las
claves públicas admitidas son `xpub`, `ypub`, `zpub` y, en redes de prueba, `tpub`, `upub` y
`vpub`. Repite el emparejamiento para cada cuenta. Las carteras multifirma, 2FA, Lightning,
las claves del Electrum antiguo y las listas de direcciones sueltas quedan fuera de esta
implementación. Si una cuenta tiene direcciones más allá del intervalo escaneado, amplía el
rango de esa cuenta en **Carteras**. El servidor solo acepta conexiones de bucle local de este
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

En el escritorio 2 de la app, abre **Nodos de la red**, selecciona **Solo mi nodo** e introduce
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

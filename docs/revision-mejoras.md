# Revisión de Nido y Kyoto

La auditoría partió de Nido `1d061d4` (0.1.3-beta) y Kyoto `0349750` de Semilla Bitcoin. Esta propuesta reúne las correcciones del servicio, el servidor local para Electrum, la actividad de las transacciones y las actualizaciones de Kyoto y Arti. Nido sigue siendo un cliente ligero. Kyoto obtiene cabeceras, filtros y bloques de los nodos Bitcoin. Arti proporciona Tor integrado. Bitcoin Core sirve de referencia para comprobar el comportamiento de Nido en regtest. [Nido de partida](https://git.semillabitcoin.com/semillabitcoin/nido/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6) · [Kyoto de partida](https://git.semillabitcoin.com/semillabitcoin/kyoto/commit/034975094dfc3c14fced742127bd25cf01ccb144)

El informe del 28 de noviembre reúne la evidencia inicial, el impacto y los criterios de aceptación de cada hallazgo. [Auditoría inicial de Nido y Kyoto](auditoria-inicial.md)

## Cambios para quien usa Nido

| Mejora | Qué cambia y cómo comprobarlo |
|---|---|
| Nodo Bitcoin propio | En **2 → Peers** se pueden guardar, editar, probar y elegir destinos por red. **Preferir mi nodo** permite recurrir a peers públicos. **Solo mi nodo** dirige el tráfico Bitcoin al destino elegido y espera a que vuelva si se desconecta. La prueba de conexión comprueba la red y si el nodo anuncia que sirve bloques y filtros compactos. Se utiliza el puerto P2P del nodo. |
| Servidor Electrum local | Se empareja una cuenta de firma única mediante su clave pública maestra, cotejando la primera dirección de recepción. El servidor ofrece por loopback el historial de las cuentas emparejadas, sus pruebas de inclusión y la difusión de envíos. Electrum conserva las claves privadas. Se admiten cuentas Legacy, SegWit anidado y SegWit nativo. |
| Actividad y confirmaciones | Nido registra los envíos que recibe por Electrum o RPC y las transacciones que detecta la cartera. La pantalla muestra entradas, salidas, cambio, comisión cuando se conocen los importes y número de confirmaciones. Los avisos permiten seguir un pago o su reemplazo mientras el servicio está abierto. El envío sigue su curso mientras se actualiza la pantalla. El origen «RPC» identifica el protocolo utilizado por Sparrow y otros clientes. |
| Estimaciones de comisión | Se puede configurar el RPC local de Bitcoin Core y consultar estimaciones para 2, 6 y 12 bloques. El servidor Electrum también expone las estimaciones. Si el estimador está desactivado o carece de muestras, Nido comunica esa condición. |
| Recuperación al cambiar de red | Si otro proceso ocupa el puerto RPC preferido, el escritorio obtiene uno libre de loopback y lo recuerda para esa red. Sparrow utiliza la dirección que muestra Nido. Si falla el arranque, la ventana permite reintentar la conexión al servicio. |
| Diagnóstico y accesibilidad | Se pueden exportar por separado la configuración personal de nodos y un diagnóstico para soporte. El segundo contiene versiones, estados y contadores agregados. Se mejoraron el foco por teclado y el contraste del texto secundario en seis temas. |

Las opciones de conexión, los tipos de cartera admitidos y las condiciones de uso de un nodo podado se detallan en la guía. [Guía de Nido](../README.md)

## Seguimiento de los 16 hallazgos

Hay 13 hallazgos con una corrección verificada y tres con cierre parcial (A06, A09 y A14). «Corregido» indica que se modificó la causa del defecto y que hay una prueba dirigida de su comportamiento. «Parcial» señala una comprobación relevante que falta, una incidencia relacionada que persiste o una medida que debe aplicar el administrador de la forja.

| ID | Estado | Hallazgo, corrección y evidencia |
|---|---|---|
| A01 | Corregido | **Rangos de direcciones.** Recepción y cambio respetan sus límites inclusivos. El detalle permite ampliar el rango y reescanear desde la altura inicial. Regtest recuperó cinco pagos, incluidos índices 999, 1000, 1001 y 1500, y conservó los 15 millones de sat de prueba después de reiniciar. |
| A02 | Corregido | **Conversión al cifrado.** La aplicación mantiene la conversión pendiente mientras quede trabajo sin guardar. Al volver a abrir la cartera se puede completar con la contraseña original. Se probaron la interrupción y la apertura de carteras de formato v1 en ambos sentidos entre versiones. |
| A03 | Corregido | **Importación de descriptores.** Se validan las entradas antes de persistirlas. En un lote mixto el RPC identifica cuáles se aceptaron y devuelve el error de cada entrada inválida. La suite incluye ese caso. |
| A04 | Corregido | **Lectura de filtros incompletos.** Ante un fallo al interpretar un filtro, Nido trata el bloque como candidato y lo comprueba. Hay pruebas de regresión del decodificador. Sigue pendiente el ensayo prolongado con entradas generadas automáticamente. |
| A05 | Corregido | **Confianza en filtros públicos.** El descubrimiento en redes públicas exige dos testigos de grupos de red distintos para aceptar compromisos de cabeceras de filtros. Kyoto prueba los votos duplicados y discrepantes. En regtest o en modo exclusivo se confía en el nodo elegido. Para aplicar la nueva comprobación al historial ya escaneado hace falta reescanearlo. |
| A06 | Parcial | **Política de red del servicio Debian.** La configuración de una instalación nueva usa Tor para bloques de cartera y difusión de transacciones. En modo híbrido las cabeceras y los filtros usan la red directa. Se probaron la configuración y la conectividad de Tor. Queda verificar por captura controlada la ruta de cada tipo de petición en todos los paquetes. |
| A07 | Corregido | **Errores al actualizar la cartera.** Un rechazo de BDK o un fallo de persistencia mantiene el punto de recuperación y se comunica como error de escaneo. Hay pruebas del rechazo y de la recuperación mediante checkpoint. |
| A08 | Corregido | **Estado de sincronización.** El RPC y la pantalla distinguen una punta antigua, desconexión y fallo de sincronización. Se comprobó que un servicio sin conexión no anuncia una sincronización completa. |
| A09 | Parcial | **Dependencias.** Se actualizaron las dependencias afectadas de red, escritorio y SQLite, y se adaptó Arti a RSA 0.10. El lock del servicio aún contiene `crypto-bigint 0.5.5` por una dependencia opcional. El árbol activo utiliza 0.7.11. El control de RustSec del servicio sigue informando del aviso. [Análisis de RustSec](dependencias-rustsec.md) |
| A10 | Corregido | **Respuestas RPC de bloques.** Los hashes y cabeceras proceden de la cadena conocida. Los datos desconocidos y parámetros inválidos obtienen errores. Se compararon siete consultas y diez campos del génesis con Bitcoin Core 32.1. |
| A11 | Corregido | **Vigilancia de la mempool.** La ampliación del rango incorpora scripts y salidas a la vigilancia. Antes, Actividad mostró un pago sustituido como vigente en 3 de 250 repeticiones. Ahora el motor ordena el reemplazo después del pago original y de sus descendientes. La regresión fallaba antes del cambio y pasó 250 de 250 veces con el parche. |
| A12 | Corregido | **Persistencia de cabeceras.** Una cola conserva los cambios que quedan por escribir, incluidas reorganizaciones. Las pruebas comprueban que continúan las consultas de la cadena en memoria y se recupera la escritura. |
| A13 | Corregido | **Exclusión entre procesos.** El sistema operativo bloquea el directorio de datos mientras se usa. Se probaron dos procesos en puertos distintos sobre un mismo directorio, el uso simultáneo de directorios independientes y la liberación del bloqueo al salir. |
| A14 | Parcial | **Controles de integración.** En el fork pasan formato, Clippy, pruebas del servicio y regtest. El 29 de noviembre la API del repositorio oficial devolvió `has_actions=false` y, para `main`, `protected=false`. El equipo de Semilla puede habilitar Actions, asignar un runner y comprobar un PR antes de exigir sus estados en la protección de `main`. [Configuración pública del repositorio](https://git.semillabitcoin.com/api/v1/repos/semillabitcoin/nido) · [Estado de main](https://git.semillabitcoin.com/api/v1/repos/semillabitcoin/nido/branches/main) · [Runners en Forgejo](https://forgejo.org/docs/latest/user/actions/overview/) |
| A15 | Corregido | **Puerto del servicio Debian.** Las instalaciones nuevas del servicio usan 8335 en mainnet y respetan la configuración existente al actualizar. El ensayo de instalación ocupó primero el puerto 8332 de Core y comprobó el arranque de Nido. |
| A16 | Corregido | **Memoria de bloques completados.** Kyoto conserva los últimos 256 hashes de solicitudes terminadas. Una prueba supera el límite, comprueba el desalojo y vuelve a solicitar un bloque antiguo. Queda medir el consumo total del proceso en una sesión prolongada de mainnet. |

## Versiones incorporadas

Los números corresponden a los manifiestos y los locks de Nido y del escritorio. El cambio de Kyoto incluye el código de integración, el quórum de cabeceras de filtros y la recuperación de descargas de peers. Su revisión está fijada a un hash público para reproducir la compilación. La adaptación de RSA modifica tres paquetes de Arti/SSH vendorizados. [Kyoto incorporado](https://github.com/enriquegrx/kyoto/commit/2ba6e76272582d12730d0915bd854ca94cebf8d9) · [Verificación de procedencia de las dependencias](../scripts/audit-tor-dirmgr.py)

| Componente | Base | Propuesta |
|---|---|---|
| Kyoto (`bip157`) y adaptador `bdk_kyoto` | 0.8.1 y 0.18.1 | Fork 0.9.0 en `2ba6e76` y adaptador 0.19.0 |
| BDK Wallet | 3.2.0 | 3.2.1 |
| Arti y biblioteca `rsa` | 0.48.0 y 0.9.10 | Arti 0.48.0 adaptado a RSA 0.10.0 |
| SQLite integrado en Arti | `rusqlite` 0.40.2 y `libsqlite3-sys` 0.38.2 | 0.41.1 y 0.39.1, con SQLite 3.54.1 |
| Cifrado de carteras | Argon2 0.5.3 y `chacha20poly1305` 0.10.1 | 0.6.0 y 0.11.0, conservando el formato v1 |
| Tauri, `tauri-build` y CLI de empaquetado | 2.12.5, 2.7.4 y 2.12.4 | 2.13.0, 2.8.0 y 2.12.6 |
| Escritorio Linux y cookies | GLib 0.18.5 y `cookie` 0.18.2 | GLib 0.22.11 y `cookie` 0.18.3 |
| CLI, URL y aleatoriedad del sistema | Clap 4.6.7, `url` 2.5.8 y dependencia directa `getrandom` 0.3.4 | 4.6.10, 2.5.9 y 0.4.3 |
| Parches del servicio | `anyhow` 1.0.104 y `zeroize` 1.9.1 | 1.0.105 y 1.9.2 |
| Servidor, ejecución asíncrona y TLS | Axum 0.8.9, Tokio 1.54.1 y Rustls 0.23.46 | Se mantienen las tres versiones |
| Bitcoin Core en las pruebas | Scripts con 31.1 | Matriz de regtest con 31.1 y 32.1 |

## Comprobaciones de la combinación

En macOS se probó el servicio de la revisión `2530d39`, que reúne los cambios de Nido, Kyoto 0.9 y Arti con RSA 0.10. El último ajuste del supervisor (`6e6b49f`) pasó de nuevo sus tres pruebas nativas. Al recompilar el servicio, su SHA-256 coincidió con el binario empleado para Electrum y Tor (`03c36bd7bef0bbca794984f55880c7331f84b98e4b46fa327c04bd0532e224df`). El formato y Clippy con advertencias tratadas como errores pasaron en ambos crates.

| Prueba | Resultado observado |
|---|---|
| Servicio y supervisor | Pasaron 296 pruebas del servicio y tres del supervisor Tauri. En la revisión posterior `6e6b49f`, que simplifica el código del supervisor, volvieron a pasar sus tres pruebas y Clippy con advertencias como errores. |
| Electrum 4.8.4 y Bitcoin Core 32.1 en regtest | Pasaron las ocho comprobaciones. Electrum verificó un pago histórico y su prueba de inclusión, firmó un gasto con una comisión de 1.000 sat y recibió el cambio. Tras reiniciar Nido, una cartera nueva de solo lectura recuperó las tres transacciones. |
| Reemplazo por comisión (RBF) | En la revisión `50d19aa`, Bitcoin Core 31.1 y 32.1 recibieron en regtest un pago, una hija que gastaba su cambio y un reemplazo del primer pago. Antes de minar, solo el reemplazo seguía en la mempool. Tras minarlo, Actividad y el RPC de Nido coincidieron con Core en qué pago se confirmó y cuáles quedaron en conflicto. [Escenario reproducible](../scripts/test-rbf-regtest.sh) · [Pruebas en GitHub](https://github.com/enriquegrx/nido/actions/runs/46251266913) |
| Tor público desde macOS | Arti alcanzó el estado operativo con una caché nueva y al volver a abrirla. En los dos arranques el verificador confirmó `IsTor=true` y el sitio onion de Tor Project respondió HTTP 200. |
| RustSec | En los 576 paquetes del lock del servicio quedó un aviso de vulnerabilidad por `crypto-bigint 0.5.5` (RUSTSEC-2026-0387). Su versión opcional estuvo ausente del árbol de compilación en los cinco destinos revisados. El lock del escritorio, con 402 paquetes, obtuvo cero avisos de vulnerabilidad. |

## Evidencia de las revisiones de origen

| Revisión | Qué se comprobó |
|---|---|
| Auditoría y funciones de cartera | Cinco escenarios de regtest con Core 31.1 y 32.1 cubrieron motor, persistencia, mempool, RBF y rangos de descriptores. Sparrow 2.5.7 en macOS recibió un pago de regtest y su saldo coincidió con Core. Ese pago lo firmó el minero de la prueba. [Pruebas de calidad](https://github.com/enriquegrx/nido/actions/runs/46169557838) |
| Kyoto 0.9 en `2ba6e76` | Pasaron 89 pruebas unitarias, cuatro de documentación y 18 de integración con Core 32.1. Se comprobó la apertura de datos anteriores, el reintento al perder un bloque y la recuperación de tres transacciones desde una cartera Electrum de solo lectura. La revisión de Nido `ad105ae` compiló instaladores en tres plataformas. [Instaladores de la revisión Kyoto](https://github.com/enriquegrx/nido/actions/runs/46169563850) |
| Arti con RSA 0.10 y corrección del puerto en `99d5de8` | Los servicios extraídos de los paquetes pasaron el arranque desde cero y la reapertura con caché en macOS, Windows y Linux. En ambos arranques el verificador de Tor confirmó la salida y el sitio onion respondió HTTP 200. En Linux se repitió una vez el trabajo tras un cierre del verificador HTTPS. Se comprobó también el recorrido Signet → mainnet → Signet con los puertos preferidos ocupados. [Instaladores y verificación de Tor](https://github.com/enriquegrx/nido/actions/runs/46185181028) |
| Distribución | Los flujos preparan un inventario CycloneDX y sumas SHA-256. Se probaron el formato y la reproducibilidad con paquetes de muestra. La atestación de un lanzamiento y las firmas con identidad de publicación requieren una publicación del equipo. [Procedencia de los paquetes](procedencia.md) |

Las pruebas de cartera usaron fondos ficticios. La recepción y la firma se pueden repetir con la prueba de Electrum en regtest. Las pruebas de Tor usan la red Tor pública y un directorio temporal. [Escenarios de regtest](../scenarios/README.md) · [Prueba con Electrum](../scripts/test-electrum-regtest.py) · [Prueba de Tor](../scripts/test-tor-live.sh)

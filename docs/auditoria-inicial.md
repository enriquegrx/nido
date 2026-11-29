# Auditoría técnica inicial de Nido y Kyoto

**28 de noviembre de 2026 · Europe/Madrid**

Esta edición en Markdown recoge el diagnóstico de los dos repositorios antes de los cambios del PR. Los resultados, las limitaciones y las prioridades corresponden a las revisiones indicadas abajo. El seguimiento recoge la corrección y las pruebas disponibles para cada uno de los 16 hallazgos. [Seguimiento de los 16 hallazgos](revision-mejoras.md) · [Revisión posterior de RustSec](dependencias-rustsec.md)

## Conclusión

La arquitectura tiene buenas decisiones de privacidad y separación de claves, y las pruebas existentes pasan. Antes de ampliar su uso conviene corregir los defectos que pueden ocultar historial, presentar un cifrado incompleto como terminado y comunicar estados de éxito falsos. También debe reforzarse el modelo de confianza de los filtros de peers públicos. La prioridad de las mejoras es integridad del resultado, privacidad coherente por paquete y, después, experiencia de uso y rendimiento.

## Versiones y alcance

- [Nido en `1d061d4`](https://git.semillabitcoin.com/semillabitcoin/nido/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6)
- [Kyoto en `0349750`](https://git.semillabitcoin.com/semillabitcoin/kyoto/commit/034975094dfc3c14fced742127bd25cf01ccb144)

Nido fija Kyoto en `74b30ba646d93f085da1fd505dccd3af3393bb27`; entre ese commit y el HEAD auditado de Kyoto solo cambia el README. Se revisaron el servicio Rust, los cambios del fork de Kyoto, el escáner compartido, el cifrado, los almacenes, el RPC, Tor, la interfaz web, el envoltorio Tauri y los scripts de distribución. Las copias originales no tienen cambios rastreados. Los ensayos de fallo se ejecutaron sobre copias temporales.

## Validación ejecutada

- Rust instalado de forma temporal, sin modificar la configuración global.
- Nido: cargo test --locked --all-targets, 247 pruebas correctas.
- Kyoto: cargo test --lib, 79 correctas y 1 ignorada; 4 doctests correctos; dos ejemplos compilados como tests, sin ejecutarlos contra la red pública.
- App Tauri: compilación de pruebas en macOS arm64 y 2 pruebas correctas, en copia temporal con sidecar local.
- Reproducciones adicionales: 9 en Nido y 2 en Kyoto. Sus aserciones verifican la presencia de los problemas: que pasen NO significa que los defectos estén corregidos.
- HTTP real de una instancia regtest vacía: autenticación, credenciales incorrectas, rechazo de Origin ajeno, CSP, antiframing, intercambio de sesión, cookie y JSON inválido verificados. También se reprodujeron los dos estados RPC incorrectos descritos en A08 y A10.
- Interfaz web abierta en navegador local: comprobados los paneles de cadena y peers, y la contradicción al día/cabeceras fallidas.
- Sintaxis correcta de 25 scripts shell, archivos Python y JavaScript incrustado; comprobaciones JSON realizadas.
- cargo-audit para el lockfile del servicio, el de la app y la resolución de Kyoto.
- cargo fmt --check y clippy --all-targets -- -D warnings fallan; los logs se conservan. Los lints no son por sí solos vulnerabilidades.

## Límites de la auditoría inicial

No se ejecutó la suite regtest con Bitcoin Core ni los escenarios con Sparrow real: no había Core instalado y las descargas oficiales de Core 30.2 fallaron por conectividad. Para poder ejecutar los tests unitarios de Kyoto se usó BITCOIND_SKIP_DOWNLOAD=1; sus tests unitarios no necesitan ese binario. No se probaron instaladores Linux/Windows, firma/notarización ni la ventana Tauri completa en ejecución. No se hizo un ataque contra peers reales, una medición de anonimato de Tor ni un fuzzing prolongado. Los resultados de RustSec son coincidencias de versiones y se matizan por funciones y características activas. Estos límites impiden interpretar este informe como una garantía de ausencia de otros defectos.

## Clasificación

- **P1.** Abordar antes de ampliar el uso o publicar una versión que afirme cubrir el comportamiento afectado.
- **P2.** Resolver en el siguiente ciclo de fiabilidad y seguridad.
- **P3.** Mantenimiento o defensa adicional.

Cada hallazgo indica si se reprodujo el comportamiento, se identificó por inspección o se evaluó como riesgo de diseño.

## Hallazgos de la auditoría inicial

### A01 · P1 · El rango importado no coincide con el escaneado

- **Tipo.** Defecto reproducido
- **Evidencia.** El rango de direcciones importado y anunciado por el RPC superaba el que realmente derivaba el escáner. Las pruebas identificaron omisiones tanto en el extremo inclusivo como al ampliar el rango.
- **Impacto.** Una wallet puede terminar el escaneo sin encontrar pagos de direcciones que Sparrow cree importadas. Es una omisión de historial y de saldo mostrado; las claves y los fondos en la cadena no se destruyen.
- **Cambio propuesto.** Validar y conservar el rango real de cada descriptor, incluido el formato [inicio,fin]; usar extremos inclusivos y extender el conjunto de scripts cuando avanza el índice usado. Reescanear el tramo necesario cuando se amplía un rango.
- **Aceptación.** En regtest, financiar índices 999, 1000, 1001 y 1500, importar rangos numéricos y en array, reiniciar y comprobar saldo e historial completos.
- **Código.** [nido/src/methods.rs:531](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/methods.rs#L531) · [nido/src/methods.rs:1265](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/methods.rs#L1265) · [nido/src/wallet_scan.rs:149](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/wallet_scan.rs#L149)

### A02 · P1 · El cifrado puede devolver éxito dejando archivos en claro

- **Tipo.** Defecto reproducido
- **Evidencia.** Una incidencia de escritura durante la conversión dejó datos de cartera sin cifrar aunque el servicio devolvió éxito y mostraba el cifrado como activo.
- **Impacto.** La indicación de protección puede ser falsa, dejando descriptores e información de wallets legibles en disco.
- **Cambio propuesto.** Propagar el error y distinguir configuración de cifrado, conversión pendiente y conversión terminada. Conservar la clave para poder continuar tras un fallo, pero no anunciar éxito mientras existan archivos pendientes. Comprobar y comunicar también los fallos al borrar registros antiguos.
- **Aceptación.** Inyectar errores de escritura, rename y disco lleno en cada fase; nunca mostrar protección completa si algún archivo permanece en claro; la siguiente apertura debe poder recuperarse.
- **Código.** [nido/src/vault.rs:344](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/vault.rs#L344) · [nido/src/vault.rs:369](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/vault.rs#L369) · [nido/src/methods.rs:1122](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/methods.rs#L1122)

### A03 · P1 · Una importación inválida se comunica como correcta

- **Tipo.** Defecto reproducido
- **Evidencia.** importdescriptors guarda las entradas antes de validarlas y devuelve success:true para todas. maybe_start_engine devuelve (), por lo que no puede propagar un error de Engine::open. Dos descriptores inválidos se aceptaron y guardaron sin crear ningún motor.
- **Impacto.** Sparrow puede considerar que la wallet está importada mientras Nido no la escanea. Se oculta la causa de un historial o saldo vacío.
- **Cambio propuesto.** Validar sintaxis, checksum cuando proceda, red, tipo público, rango y emparejamiento; devolver un resultado real por entrada; persistir solo entradas aceptadas y devolver los errores de creación del motor.
- **Aceptación.** Una importación inválida debe fallar explícitamente, no dejar descriptores activos y permitir que otras entradas válidas del mismo lote se traten conforme al contrato RPC documentado.
- **Código.** [nido/src/methods.rs:405](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/methods.rs#L405) · [nido/src/methods.rs:1272](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/methods.rs#L1272)

### A04 · P1 · Un filtro truncado provoca panic al buscar coincidencias

- **Tipo.** Defecto de robustez reproducido
- **Evidencia.** Las pruebas de decodificación de filtros compactos BIP158 encontraron que un error de lectura se propagaba como un fallo de la tarea del escáner.
- **Impacto.** Un error de decodificación podía interrumpir el escaneo de las carteras mientras el RPC seguía respondiendo. En la revisión se observó el fallo de disponibilidad. La comprobación del compromiso del filtro seguía activa.
- **Cambio propuesto.** Devolver Result o un estado inválido al decodificar; rechazar el peer o verificar el bloque según una política explícita. Supervisar la tarea del escáner para que un fallo no la deje detenida en silencio.
- **Aceptación.** Cubrir filtros incompletos y codificaciones inválidas en pruebas de robustez y comprobar que el escáner continúa o comunica el error.
- **Código.** [kyoto/src/chain/mod.rs:279](https://git.semillabitcoin.com/semillabitcoin/kyoto/src/commit/034975094dfc3c14fced742127bd25cf01ccb144/src/chain/mod.rs#L279) · [nido/src/scanner.rs:901](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/scanner.rs#L901)

### A05 · P1 · Los filtros de peers públicos se aceptan con quórum de uno

- **Tipo.** Riesgo de diseño comprobado
- **Evidencia.** La configuración del escáner permitía aceptar compromisos de filtros con una sola fuente. El nodo separado de cabeceras Bitcoin tenía su propia configuración de peers.
- **Impacto.** La integridad del historial de la cartera dependía de una única fuente de compromisos de filtros. Las cabeceras Bitcoin con prueba de trabajo no autentican esos compromisos.
- **Cambio propuesto.** Separar quórum de validación y número de descargadores; contrastar compromisos con al menos dos peers diversos, usar el más rápido para descargar contenidos ya comprometidos y tratar los desacuerdos sin marcar sincronización completa. El modo nodo propio debe declarar su modelo de confianza.
- **Aceptación.** Comprobar que la discrepancia entre fuentes independientes se detecta y que la cartera solo se declara sincronizada al alcanzar el quórum.
- **Código.** [nido/src/scanner.rs:244](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/scanner.rs#L244) · [kyoto/src/lib.rs:394](https://git.semillabitcoin.com/semillabitcoin/kyoto/src/commit/034975094dfc3c14fced742127bd25cf01ccb144/src/lib.rs#L394) · [kyoto/src/node.rs:114](https://git.semillabitcoin.com/semillabitcoin/kyoto/src/commit/034975094dfc3c14fced742127bd25cf01ccb144/src/node.rs#L114)

### A06 · P1 · El paquete Debian de servicio descarga bloques sin Tor por defecto

- **Tipo.** Configuración comprobada y reproducida
- **Evidencia.** packaging/deb/nido.default deja NIDO_EXTRA_ARGS vacío y el servicio no usa --app ni --tor. Se reprodujo el parseo de esos argumentos: tor=false y tx_tor=true. La descarga de bloques queda directa y solo las transacciones usan el Tor integrado. Esto afecta al paquete de servicio nido; no se extiende esta conclusión al .deb de escritorio generado por Tauri.
- **Impacto.** El comportamiento del servicio difiere del Tor por defecto descrito de forma general en el README. Los peers de bloques pueden observar la IP de conexión y los bloques solicitados.
- **Cambio propuesto.** Unificar la política de privacidad por defecto entre distribuciones o describir claramente la diferencia antes de conectar. Añadir una opción persistente de Tor para el servicio, sin depender de funciones exclusivas del escritorio.
- **Aceptación.** Arrancar cada tipo de paquete con una instalación limpia y verificar por captura controlada que las solicitudes de bloques cumplen la política anunciada y no hacen fallback silencioso.
- **Código.** [nido/packaging/deb/nido.default:20](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/packaging/deb/nido.default#L20) · [nido/packaging/deb/nido.service:13](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/packaging/deb/nido.service#L13) · [nido/src/main.rs:174](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/main.rs#L174)

### A07 · P2 · Una actualización rechazada por BDK se marca como sincronizada

- **Tipo.** Defecto reproducido
- **Evidencia.** Engine::apply ignora el Result de Wallet::apply_update. apply_update marca synced=true incluso si apply no aplica o no guarda la actualización. Se inyectó una cadena sin punto de conexión: la punta de la wallet siguió en cero y is_synced pasó a true.
- **Impacto.** Un fallo de conexión de cadena puede quedar oculto como estado al día con datos anteriores. La reproducción es a nivel de componente; no demuestra por sí sola una forma remota de producir esa actualización.
- **Cambio propuesto.** Propagar CannotConnectError y distinguir actualización aplicada, persistencia fallida y wallet detenida. Solo avanzar el estado de sincronización cuando se hayan cumplido las condiciones reales; mostrar un estado degradado si falla el guardado.
- **Aceptación.** Una actualización sin ancestro común y una escritura fallida deben producir un error visible, conservar el último estado válido y no borrar el checkpoint pendiente.
- **Código.** [nido/src/engine.rs:581](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/engine.rs#L581) · [nido/src/engine.rs:480](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/engine.rs#L480)

### A08 · P2 · La descarga fallida de cabeceras se anuncia al día

- **Tipo.** Defecto reproducido en componente y HTTP
- **Evidencia.** HeaderChain::tip solo devuelve downloading=true en SyncState::Syncing. En Failed devuelve false. getblockchaininfo interpreta ese false como verificationprogress=1 e initialblockdownload=false. Se reprodujo por unidad y en una instancia real sin peers; la interfaz mostraba al día y bloque cero.
- **Impacto.** Sparrow y el usuario reciben un estado de sincronización incorrecto y sin advertencia cuando falta la cadena actual.
- **Cambio propuesto.** Exponer estados distintos de sincronizando, actualizado, sin conexión y error; derivar el RPC de is_synced y frescura de la punta, manteniendo el error en warnings o en un campo de estado estable.
- **Aceptación.** Sin peers, con una punta antigua y tras un fallo de red, la interfaz y el RPC deben coincidir y no declarar 100% de verificación.
- **Código.** [nido/src/headers.rs:263](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/headers.rs#L263) · [nido/src/methods.rs:669](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/methods.rs#L669)

### A09 · P2 · Los lockfiles incluyen avisos RustSec pendientes de resolver

- **Tipo.** Dependencias afectadas identificadas
- **Evidencia.** cargo-audit 0.23.0, con la base RustSec del 28 de noviembre, identificó cuatro avisos de vulnerabilidad en Nido y dos en la app. El aviso de url aparece en ambos. Kyoto tenía cero avisos en la resolución generada para esta auditoría.
- **Impacto.** La presencia de una versión afectada requiere actualizar o justificar su uso; no demuestra que cada función vulnerable se ejecute en Nido. El aviso cookie requiere una característica no activada en el árbol macOS comprobado y un patrón fork sin exec que no se ha encontrado.
- **Cambio propuesto.** Actualizar mediante los crates padres compatibles, revisar las características activas y añadir RustSec para los dos lockfiles de Nido. Documentar excepciones precisas con fecha de revisión; no introducir ignores generales ni actualizar a ciegas versiones mayores.
- **Aceptación.** Los tres árboles deben estar auditados; cada aviso restante debe tener una justificación de alcance, plataforma y ruta de ejecución, además de sus pruebas.
- **Código.** [nido/Cargo.toml:14](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/Cargo.toml#L14) · [nido/app/Cargo.toml:20](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/app/Cargo.toml#L20)

### A10 · P2 · Algunas llamadas RPC inventan respuestas positivas para datos desconocidos

- **Tipo.** Defecto reproducido
- **Evidencia.** Algunas consultas de bloques, cabeceras y estadísticas devolvían valores de prueba en lugar de un error cuando no disponían del dato solicitado.
- **Impacto.** Un cliente puede tratar datos desconocidos o inválidos como respuestas válidas. La compatibilidad declarada con Bitcoin Core resulta engañosa en esas rutas.
- **Cambio propuesto.** Devolver errores compatibles con Core para hash inválido, altura fuera de rango y bloque desconocido. Reservar los stubs para fixtures de pruebas. Separar campos no soportados de datos reales.
- **Aceptación.** Comparar respuestas y códigos de error con Bitcoin Core para parámetros inválidos, bloques inexistentes, genesis de cada red y el arranque sin conexión.
- **Código.** [nido/src/methods.rs:1215](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/methods.rs#L1215) · [nido/src/state.rs:179](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/state.rs#L179)

### A11 · P2 · La vigilancia de mempool solo conoce los primeros cien scripts

- **Tipo.** Defecto reproducido y limitación ya documentada
- **Evidencia.** Engine::open construye gossip_spks con take(GOSSIP_LOOKAHEAD), donde el límite es 100, desde el inicio de cada keychain. Se reprodujo que la dirección externa de índice 100 no está suscrita. El conjunto no se recalcula conforme crece el índice usado. Además, el runner ya clasifica mempool como fallo conocido.
- **Impacto.** Pagos sin confirmar a direcciones habituales de una wallet con uso elevado pueden no aparecer hasta que se minan, con una experiencia distinta a la esperada de un servidor Core.
- **Cambio propuesto.** Suscribir scripts revelados, lookahead actual y outpoints relevantes; actualizar la suscripción tras cada cambio del índice. Explicar la visibilidad parcial del mempool mientras exista y no tratar el fallo conocido como una cobertura satisfactoria.
- **Aceptación.** Probar un pago no confirmado al índice 100 y a una dirección posterior al último índice usado, junto con RBF, doble gasto y reconexión.
- **Código.** [nido/src/engine.rs:28](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/engine.rs#L28) · [nido/src/engine.rs:371](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/engine.rs#L371) · [nido/scenarios/run.sh:37](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/scenarios/run.sh#L37)

### A12 · P2 · Un fallo al guardar cabeceras deja de actualizar la vista de cadena

- **Tipo.** Defecto por inspección
- **Evidencia.** Al fallar save_changes se asigna saving=false. Los eventos siguientes solo se reflejan en HeaderStore cuando saving es true. No existe ahí un cambio a almacenamiento en memoria ni un reintento de escritura.
- **Impacto.** Mientras dure ese nodo, las consultas al almacén compartido pueden conservar una punta antigua aunque Kyoto reciba nuevas cabeceras. No se ha inyectado un disco lleno real en esta auditoría.
- **Cambio propuesto.** Separar estado canónico en memoria y durabilidad en disco. Mantener las cabeceras utilizables al fallar la persistencia, notificar el error y reintentar sin presentar la punta antigua como actual.
- **Aceptación.** Inyectar fallo de escritura durante un bloque conectado y durante un reorg; las consultas deben seguir la cadena válida en memoria y advertir de la falta de persistencia.
- **Código.** [nido/src/headers.rs:406](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/headers.rs#L406) · [nido/src/headers.rs:410](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/headers.rs#L410)

### A13 · P2 · No hay exclusión entre procesos que comparten directorio de datos

- **Tipo.** Riesgo operativo por inspección
- **Evidencia.** El arranque protege de forma indirecta el puerto TCP, pero no adquiere un bloqueo exclusivo del data-dir. Dos procesos con puertos diferentes pueden usar las mismas cabeceras, wallets y nombres temporales de escritura. No se ha forzado corrupción de datos reales.
- **Impacto.** Instancias concurrentes pueden sobrescribir cambios o competir por archivos .tmp y almacenes append-only; esto afecta a recuperación y durabilidad.
- **Cambio propuesto.** Adquirir un bloqueo exclusivo por directorio antes de abrir los almacenes y mantenerlo durante toda la vida del proceso; rechazar con un error claro la segunda instancia. El PID por sí solo no sustituye un bloqueo del sistema operativo.
- **Aceptación.** Arrancar dos procesos con el mismo data-dir y puertos distintos: el segundo debe salir sin tocar archivos; con directorios distintos ambos deben funcionar.
- **Código.** [nido/src/main.rs:216](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/main.rs#L216) · [nido/src/vault.rs:117](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/vault.rs#L117)

### A14 · P2 · La CI del fork no protege main y sus checks actuales fallan

- **Tipo.** Configuración y comprobaciones ejecutadas
- **Evidencia.** El workflow principal de Kyoto limita push y pull_request a master, pero el checkout está en main. cargo fmt --check falla en ambos repositorios con Rust 1.100.1; clippy -D warnings falla en Kyoto por un mut innecesario y en Nido por múltiples lints. No se ha consultado la configuración privada de runners ni se afirma que no exista otra CI externa.
- **Impacto.** El workflow versionado no se dispara para la rama de trabajo y el comando just check no está verde. La existencia de muchas pruebas correctas no asegura que un cambio nuevo pase controles antes de publicarse.
- **Cambio propuesto.** Adaptar los eventos a main y al sistema Forgejo que realmente se ejecute; fijar toolchain y normalizar formato/lints en un cambio separado. Añadir PR, pruebas unitarias, regtest y auditoría de los lockfiles como controles obligatorios.
- **Aceptación.** Abrir una PR de prueba y verificar que los checks se ejecutan en main; fmt, clippy y tests deben estar verdes en las plataformas soportadas.
- **Código.** [kyoto/.github/workflows/ci.yml:12](https://git.semillabitcoin.com/semillabitcoin/kyoto/src/commit/034975094dfc3c14fced742127bd25cf01ccb144/.github/workflows/ci.yml#L12) · [kyoto/justfile:8](https://git.semillabitcoin.com/semillabitcoin/kyoto/src/commit/034975094dfc3c14fced742127bd25cf01ccb144/justfile#L8)

### A15 · P2 · El servicio Debian vuelve a ocupar el puerto de Bitcoin Core

- **Tipo.** Configuración comprobada
- **Evidencia.** NIDO_LISTEN_PORT=8332 en packaging/deb/nido.default, mientras los valores de la app usan 8335 y el README explica la convivencia con Core. El workflow deb prueba explícitamente 8332, por lo que valida esa divergencia.
- **Impacto.** Una instalación con Bitcoin Core en su puerto habitual puede impedir el arranque del servicio o inducir a confundir los dos endpoints. No afecta al puerto por defecto de la app Tauri.
- **Cambio propuesto.** Cambiar el valor predeterminado del paquete de servicio al puerto propio de Nido y ofrecer migración que respete configuraciones ya editadas. Actualizar instrucciones y prueba de instalación.
- **Aceptación.** Con Core escuchando en 8332, una instalación limpia de Nido debe arrancar en 8335 y ambos endpoints deben identificarse de forma inequívoca.
- **Código.** [nido/packaging/deb/nido.default:15](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/packaging/deb/nido.default#L15) · [nido/src/desktop.rs:21](https://git.semillabitcoin.com/semillabitcoin/nido/src/commit/1d061d4c03d109e5ccb2bfeedf349f7bfeabc8f6/src/desktop.rs#L21)

### A16 · P3 · Los hashes de bloques completados no se desalojan

- **Tipo.** Defecto reproducido de crecimiento de memoria
- **Evidencia.** BlockQueue.completed añade cada hash distinto y no se limpia al completar o remove. Se procesaron 10000 bloques ficticios; la cola quedó vacía y el set conservó 10000 hashes, incluso después de remove.
- **Impacto.** El consumo crece durante la vida del nodo. En Nido los reinicios periódicos del escáner mitigan la duración de ese crecimiento, por lo que este punto tiene menos prioridad que los defectos de saldo y privacidad.
- **Cambio propuesto.** Usar una caché de tamaño o antigüedad acotada para reconocer respuestas tardías y retirar las entradas al reiniciar o reorganizar la sesión.
- **Aceptación.** Un ensayo prolongado debe mantener el tamaño máximo de la caché y seguir distinguiendo respuestas tardías de solicitudes desconocidas.
- **Código.** [kyoto/src/chain/block_queue.rs:74](https://git.semillabitcoin.com/semillabitcoin/kyoto/src/commit/034975094dfc3c14fced742127bd25cf01ccb144/src/chain/block_queue.rs#L74)

## Dependencias y alcance de los avisos

La base RustSec usada tiene 1571 avisos y commit `3eebb903ba6c43f60c57dc0e15fa61eef06231d1`, actualizado el 28/11/2026. No se han aplicado actualizaciones a los repositorios auditados.

### Nido · crypto-bigint 0.5.5

RUSTSEC-2026-0387; parche publicado: >=0.7.6.
Aritmética con variaciones temporales; llega por el árbol criptográfico de Arti. No se ha demostrado una operación secreta explotable desde Nido. [Ficha RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html)

### Nido · libsqlite3-sys 0.38.2

RUSTSEC-2026-0459; parche publicado: >=0.39.0.
El SQLite integrado en Arti se encontraba en el intervalo afectado. La aplicabilidad del aviso depende de cómo se abre la base de datos local y de la procedencia de sus archivos. [Ficha RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html)

### Nido · rsa 0.9.10

RUSTSEC-2023-0071; parche publicado: >=0.10.0.
Problema temporal en operaciones RSA privadas. No se ha demostrado que Nido ofrezca el oráculo requerido; las claves de gasto Bitcoin no se custodian aquí. [Ficha RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)

### Nido y app · url 2.5.8

RUSTSEC-2026-0592; parche publicado: >=2.5.9.
RustSec describía un posible desbordamiento de pila en el tratamiento de orígenes de URL. Quedaba por establecer si la aplicación procesaba entradas externas por la ruta afectada. [Ficha RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html)

### App · cookie 0.18.2

RUSTSEC-2026-0594; parche publicado: >=0.18.3.
El árbol macOS inspeccionado solo activa cookie/default, no private. El aviso requiere PrivateJar y fork sin exec; no se ha encontrado ese uso. Aviso de versión con condiciones no observadas. [Ficha RUSTSEC-2026-0594](https://rustsec.org/advisories/RUSTSEC-2026-0594.html)

Otros avisos: Nido incluye bincode, chrono, humantime y paste sin mantenimiento. La app incluye chrono y proc-macro-error sin mantenimiento, y glib con RUSTSEC-2024-0429, clasificado como unsound; glib pertenece al árbol Linux y no al macOS que se compiló. Revisar la cadena Tauri/GTK en esa plataforma. La comprobación de versiones retiradas de la app no pudo completarse por errores del índice; el informe final de la app se generó con --no-yanked. No se afirma que esa comprobación esté limpia.

## Mejoras de producto prioritarias

1. Nodo propio en la app. Añadir modo automático, nodo preferido y solo mi nodo. Pedir host/IP, puerto y ruta Tor; comprobar NETWORK, WITNESS y COMPACT_FILTERS, altura, latencia y red. Un servidor RPC 8332 no equivale al endpoint P2P 8333 de Kyoto. En modo estricto no descubrir ni conectar terceros, tampoco en el sondeo CBF, el nodo de cabeceras, el gossip o la descarga Tor; cualquier fallback debe requerir una elección explícita. Guardar la opción por red y ofrecer una prueba de conexión.
2. Panel de peers útil. Listar conectados, IP/onion, función (cabeceras/filtros/bloques/gossip), transporte, velocidad, última respuesta y motivo de desconexión. Añadir selección, desconexión y bloqueo temporal. No presentar un mero peer preferido como una conexión exclusiva.
3. Estados comprensibles. Separar sin peers, Tor arrancando, sincronizando, escaneando, error, datos no guardados y listo. Mostrar la última verificación y una acción que ayude a resolver cada fallo.
4. Reescaneo y recuperación. Mostrar rango real y altura inicial; ofrecer ampliación de rango y reescaneo controlado. Exportar configuración pública y diagnósticos de integridad sin pedir semilla ni claves privadas.
5. Accesibilidad. La interfaz ofrece temas, atajos y zoom, pero merece una validación de contraste, foco visible y lector de pantalla; la captura local muestra mucho texto pequeño y tenue. Esta es una mejora de experiencia, no una certificación WCAG fallida.

## Mejoras de arquitectura y mantenimiento

- Extraer una biblioteca del servicio para probar dominio y RPC sin depender del main monolítico; dividir methods.rs por contratos y scanner.rs por estados con transiciones verificables.
- Separar velocidad de descarga, confianza de filtros y política de privacidad. Mantener el fork pequeño y proponer upstream cambios acompañados de pruebas adversarias.
- Propagar errores tipados de BDK, cifrado y persistencia; supervisar las tareas Tokio y no descartar el canal warn_rx del nodo de filtros.
- Limitar colas y cachés por bytes además de por elementos; usar backpressure donde los eventos no deben crecer sin límite. Medir RSS, disco y red con escenarios repetibles antes de optimizar.
- Desbloqueo y KDF costosos fuera de workers críticos; límites y mensajes claros para peticiones inválidas. Validar --network con enum en vez de aceptar un nombre desconocido como regtest y evitar casts u64 a u32 que trunquen alturas.
- Revisar permisos de directorios y archivos de wallets en instalaciones sin cifrado; asegurar exclusión de procesos y coherencia entre estado de wallet, metadatos y checkpoints.
- En modo CLI, generar credenciales por defecto o exigirlas; al permitir escucha fuera de loopback, requerir una configuración consciente del transporte. La app ya genera contraseñas aleatorias. Restringir Host a los endpoints previstos como defensa adicional frente a rebinding; el rechazo de Origin por sí solo no valida Host. No se ha demostrado un exploit de navegador contra la configuración de escritorio.
- Afinar las garantías públicas: Tor protege el transporte de bloques/transacciones en los modos descritos, pero las cabeceras y filtros del modo híbrido salen directamente. No prometer que elimina cualquier correlación temporal o adversario global.

## Publicación y cadena de suministro

La ausencia de firma de los instaladores está reconocida en el README y no se presenta como un hallazgo nuevo de explotación. Para ampliar distribución: firma Developer ID y notarización macOS, firma Windows, hashes y manifiestos firmados de cada versión, SBOM, procedencia verificable y política de versiones/dependencias. Fijar acciones de CI a commits y revisar permisos del sistema de Forgejo. Los builds deben comprobar todos los lockfiles, también el de Tauri; los artefactos de servicio y escritorio han de identificarse claramente para evitar confundir sus puertos y valores de Tor.

## Plan de trabajo propuesto

- Fase 1 — Corrección funcional y privacidad: A01,A02,A03,A04,A06,A07,A08 y A10. Añadir las pruebas de comportamiento esperado y corregirlas hasta que pasen; no reutilizar sin cambiar las aserciones las reproducciones que confirman el defecto.

- Fase 2 — Confianza y durabilidad: A05,A09,A11,A12,A13. Añadir peers adversarios, fallos de disco, reinicios, reorgs y rangos amplios al regtest. Resolver las dependencias con su alcance probado.

- Fase 3 — Controles de publicación: A14,A15 y firma/procedencia; hacer obligatorios los checks en la rama y plataforma reales.

- Fase 4 — Nodo propio, panel de peers y accesibilidad; optimizar memoria y rendimiento con medidas, incluido A16.

La salida de la beta debe exigir ensayos con Sparrow real, instaladores en los tres sistemas y pruebas de privacidad con Tor caído que demuestren ausencia de fallback no autorizado.

## Decisiones que ya están bien encaminadas

Las claves de gasto permanecen fuera de Nido en el uso previsto. Se usa XChaCha20-Poly1305 con nonces aleatorios y Argon2id, y el cambio de contraseña reenvuelve la clave de datos. Hay escrituras mediante archivo temporal, sync y rename en el almacén de wallets, comprobaciones de integridad de filtros y tests de recuperación. El Tor integrado crea grupos de aislamiento por conexión; el camino de bloques Tor comprueba hash, merkle y compromiso witness. El HTTP rechaza origen ajeno, usa sesión HttpOnly/SameSite y protege de framing; la interfaz incrustada no depende de CDNs. Los tests existentes cubren numerosas reconexiones, multisig, RBF y checkpoints. Estas decisiones son una buena base, aunque no anulan los defectos identificados.

## Evidencias de la revisión inicial

El archivo de trabajo de la auditoría conserva los resultados de pruebas, análisis de formato y Clippy, la consulta a RustSec, la resolución de dependencias de Kyoto y los resultados RPC. Se usaron copias temporales de los repositorios, una instancia local de regtest y datos de prueba. Esta edición pública resume las comprobaciones de robustez y omite las entradas de fallo y las órdenes del entorno temporal. Los escenarios que validan las correcciones están enlazados en el [seguimiento del PR](revision-mejoras.md).

## Referencia del modelo de filtros

BIP157 explica el contraste de cabeceras de filtros y la detección de peers deshonestos; el compromiso de filtro no forma parte de la cabecera PoW Bitcoin. [Especificación BIP157](https://bips.dev/157/)

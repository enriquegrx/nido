# Revisión de Nido y Kyoto

La comparación parte de los commits públicos `1d061d4` de Nido y `0349750` de Kyoto de Semilla Bitcoin. El trabajo se publica en la rama `mejoras` de cada copia. Los borradores permiten revisar los cambios por commit o descargar el diff completo. El formato automático de Nido está en un commit independiente. [Revisar Nido](https://github.com/enriquegrx/nido/pull/1) · [Revisar Kyoto](https://github.com/enriquegrx/kyoto/pull/1)

## Conectar un nodo propio

En el escritorio 2, abre **Peers**. Puedes guardar, editar o quitar destinos y elegir una política por red. **Automático** descubre peers públicos. **Preferir mi nodo** prueba primero el destino elegido para cabeceras y filtros y permite usar peers públicos. **Solo mi nodo** dirige las conexiones Bitcoin al destino elegido y reintenta cuando se cae. Esta última opción deposita la confianza de los filtros en ese nodo.

Introduce el nombre, IP o dirección onion y el **puerto P2P**, normalmente 8333 en mainnet. **Probar conexión** comprueba la red y los servicios de bloques, witness y filtros compactos que anuncia el peer. Muestra la altura anunciada y el tiempo del intento. El RPC local que usa Sparrow tiene su propio puerto, 8335 en mainnet. Los destinos guardados se pueden gestionar sin editar archivos ni pasar parámetros al arrancar. El panel permite exportar la configuración personal con los destinos. Para compartir un problema con soporte, la ayuda ofrece otro JSON con versiones, políticas, alturas, estados y contadores agregados. Se comprobó que ese diagnóstico excluye destinos, importes, credenciales e identificadores de carteras y transacciones.

## Resultados de los 16 hallazgos

| Hallazgo | Cambio verificable en la propuesta |
|---|---|
| A01 · Rangos | Se conservan por separado los rangos inclusivos de recepción y cambio. En regtest se encontraron pagos en los índices 999, 1000, 1001 y 1500, incluido uno de cambio en 1500. El detalle de la cartera muestra el rango de recepción, el de cambio y la altura inicial. Desde allí se puede confirmar una ampliación y reescanear. La ampliación recuperó los cinco pagos históricos y los 15.000.000 sat se conservaron tras reiniciar. |
| A02 · Cifrado | Una conversión interrumpida conserva un estado pendiente y comunica el error. La siguiente apertura permite reintentarlo. El formato v1 se comprobó con ambas versiones del programa. |
| A03 · Importación | Se validan los descriptores y rangos antes de persistirlos. Cada entrada tiene su resultado y el cliente recibe el error de creación del motor. |
| A04 · Filtros incompletos | Un error de lectura desde Kyoto o desde el almacén de filtros trata el bloque como una posible coincidencia para verificarlo. Se añadieron pruebas de regresión del decodificador. |
| A05 · Confianza de filtros | Nido requiere dos testigos de grupos de red distintos en redes públicas con descubrimiento. Kyoto conserva un solo descargador para el contenido ya comprometido. En regtest y en modo exclusivo basta el nodo elegido. La comprobación se aplica a nuevos compromisos procesados. Un historial previamente escaneado requiere un reescaneo para volver a contrastarlo. |
| A06 · Privacidad Debian | El servicio usa Tor integrado por defecto para solicitar bloques de la cartera y transmitir transacciones. Las cabeceras y los filtros del modo híbrido siguen usando conexiones directas. |
| A07 · Actualización de cartera | Si BDK rechaza la cadena o falla la escritura, Nido comunica un estado degradado y conserva el punto de recuperación. El escáner reintenta el trabajo pendiente. |
| A08 · Estado de cadena | Una punta antigua, una desconexión o un fallo de cabeceras se indican en el RPC y la interfaz. Solo una punta sincronizada y reciente figura como actualizada. |
| A09 · Dependencias | Se actualizaron URL, Cookie y la pila gráfica de Tauri. Auditoría de los locks distribuidos y del árbol de Kyoto. Se actualizó también el SQLite integrado de Arti. Quedan dos coincidencias en el lock del servicio, con análisis de características y plataforma. [Detalle de RustSec](dependencias-rustsec.md) |
| A10 · RPC de bloques | Las cabeceras y hashes proceden de la cadena conocida. Las solicitudes inválidas o desconocidas devuelven errores. Se compararon siete consultas y diez campos de génesis directamente con Core 32.1. |
| A11 · Mempool | Nido actualiza la suscripción de scripts y salidas vigiladas. El pago al índice 100 se observó antes de minarlo y el reemplazo RBF se contrastó con Core. La visibilidad de mempool de un cliente ligero depende de los anuncios de los peers conectados. |
| A12 · Persistencia de cabeceras | La cadena en memoria sigue avanzando al fallar una escritura. Una cola conserva los cambios pendientes, incluidas reorganizaciones, hasta que pueden guardarse. |
| A13 · Exclusión de procesos | Un bloqueo del sistema operativo reserva el directorio. Se verificaron dos procesos con puertos diferentes, dos directorios independientes y la liberación al terminar el proceso. |
| A14 · Integración continua | Ambas copias prueban cambios dirigidos a `main` y `mejoras`. Se añadieron comprobaciones de formato, Clippy, pruebas y regtest. En las dos copias públicas, GitHub exige los checks configurados para integrar en `main`, con excepción de administrador. En Nido se exigen calidad y los dos controles de RustSec. En Kyoto se exigen formato y análisis estable, características, integración, compilador mínimo y pruebas en los tres sistemas. La configuración de Forgejo corresponde a sus administradores. |
| A15 · Puerto de servicio | En instalaciones nuevas el servicio Debian escucha en 8335. `dpkg` conserva las configuraciones modificadas. La prueba de instalación reserva antes el puerto 8332. |
| A16 · Memoria | Kyoto limita la caché de hashes de bloques terminados. Las pruebas comprueban el límite y la clasificación de respuestas tardías. |

## Versiones y pruebas

El servidor se escribe en Rust 2024. La interfaz es HTML, CSS y JavaScript embebidos, servidos por Axum. El escritorio Tauri abre esa misma interfaz y lanza el servicio como proceso auxiliar. Nido usa Kyoto y BDK para trabajar como cliente ligero de Bitcoin. Bitcoin Core es el nodo compatible y la referencia de las pruebas de extremo a extremo.

| Componente | Base de Semilla | Rama de revisión |
|---|---|---|
| Bitcoin Core en el entorno de pruebas | 31.1 en los scripts | CI verificada con 31.1 y 32.1, descargas comprobadas por SHA-256. Regtest local con 31.0 y 32.1. |
| BDK Wallet | 3.2.0 | 3.2.1. Las pruebas de transacciones sin confirmar firman sus inputs de regtest. |
| Kyoto / adaptador BDK | fork bip157 0.8.1 / bdk_kyoto 0.18.1 | La rama `mejoras` usa el fork `797d5fe` y el adaptador `669aedc`. En la rama `ensayo/kyoto-0.9`, Nido fija el fork de Kyoto 0.9.0 al commit `2ba6e76` y el adaptador publicado bdk_kyoto 0.19.0. Se conservaron el quórum de cabeceras de filtro y los reintentos de peers. Pasaron las 295 pruebas de Nido y se verificaron en regtest la reconexión, la recuperación tras fallar un bloque del almacén, los pagos con Electrum y el reemplazo RBF. |
| Escritorio | Tauri 2.12.5 y tauri-build 2.7.4 | Tauri 2.13.0, tauri-build 2.8.0 y CLI de empaquetado 2.12.6 |
| Cifrado de cartera | Argon2 0.5.3 y chacha20poly1305 0.10.1 | Argon2 0.6.0 y chacha20poly1305 0.11.0, conservando el formato, los parámetros y el algoritmo XChaCha20-Poly1305 |
| Red y ejecución | Axum 0.8.9, Tokio 1.54.1, Arti 0.48.0, Rustls 0.23.46 | Mismas versiones, con configuración y pruebas revisadas |
| CLI | Clap 4.6.7 | Clap 4.6.10 |
| Aleatoriedad del sistema | getrandom 0.3.4 | getrandom 0.4.3 como dependencia directa del servicio y de la app |

El 28 de noviembre de 2026 la página oficial de Bitcoin Core identificaba 32.1 como la última versión estable. Las pruebas locales usaron directorios temporales y fondos ficticios de regtest. [Descarga oficial](https://bitcoincore.org/en/download/) · [Versión en GitHub](https://github.com/bitcoin/bitcoin/releases/tag/v32.1)

- **Nido con Bitcoin Core**. En GitHub pasaron sincronización, tres reinicios con persistencia, recepción en mempool, reemplazo RBF y ampliación de rangos con Core 31.1 y 32.1. La misma batería pasó localmente con 31.0 y 32.1. [CI con ambas versiones](https://github.com/enriquegrx/nido/actions/runs/46151831682)
- **Sparrow 2.5.7 con Core 32.1**. Pasaron pagos en vivo, ampliación del límite de direcciones, recuperación de cartera cifrada y cuatro tipos de dirección. Para los cuatro tipos se compararon ocho operaciones y 186.000.000 sat con Core, incluido Taproot.
- **Kyoto**. Pasaron 85 pruebas unitarias, cuatro de documentación y 16 de integración con Core 31.0. Una unitaria y una de integración ya estaban marcadas para omitir. GitHub Actions completó sus diez trabajos, incluidos Windows, Linux y macOS. [Ejecución de Kyoto](https://github.com/enriquegrx/kyoto/actions/runs/46150971277)
- **Nodo exclusivo**. Con un proxy SOCKS de prueba se verificaron el rechazo de una red equivocada, la detección de un peer sin filtros, la persistencia del destino, la reconexión y la ausencia de conexiones a otros peers durante la caída.
- **Paquete Debian**. La instalación, el arranque y la retirada del paquete de servicio pasaron en el runner Linux con el puerto 8332 previamente ocupado. [Prueba de instalación](https://github.com/enriquegrx/nido/actions/runs/46151371939)
- **Cifrado de escritorio**. Una cartera ficticia creada con el formato anterior se abrió con la versión actualizada y se comprobó también el sentido inverso. En Sparrow se verificaron el estado bloqueado, la contraseña incorrecta, el desbloqueo y la recuperación posterior del historial.
- **Accesibilidad**. En los seis temas se midió el contraste del texto secundario sobre cinco superficies. El mínimo pasó de 2,17:1 a 4,65:1. En Chrome se comprobaron foco, selector de nodo, diálogos y navegación con teclado en español e inglés. Queda pendiente la prueba manual con lector de pantalla.
- **Procedencia de distribución**. Se añadieron dos inventarios CycloneDX y un manifiesto de hashes de los paquetes para los futuros tags de publicación. Se validaron el esquema y la reproducibilidad con ficheros de muestra. La primera atestación de GitHub requiere publicar un tag. [Verificación de procedencia](procedencia.md)
- **Auditoría continua**. El lock de la app registra cero coincidencias de vulnerabilidad y un aviso de mantenimiento. El servicio mantiene dos coincidencias. RSA entra en el binario y `crypto-bigint 0.5.5` solo figura en el lock. La comprobación de RustSec falla mientras estén presentes. [Análisis por dependencia](dependencias-rustsec.md)

## Alcance pendiente antes de distribuir

La firma con Developer ID y la notarización de macOS, así como la firma de Windows, requieren las identidades de publicación del equipo. Continúan abiertas la validación de privacidad en una red Tor real, una prueba prolongada de fuzzing y la medición sostenida del consumo en mainnet. El panel de peers permite gestionar destinos guardados. La desconexión manual y el bloqueo temporal de peers públicos se pueden revisar como mejoras posteriores. La extracción de una biblioteca interna del servicio y el rediseño de colas por presupuesto de bytes requieren otra revisión con medidas de rendimiento.

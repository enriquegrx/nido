# Revisión de Nido y Kyoto

Esta revisión parte de Nido `1d061d4` y Kyoto `0349750` de Semilla Bitcoin. Cada propuesta se compara con la rama `main` de su copia. Los cambios están en desarrollo.

[Comparar Nido](https://github.com/enriquegrx/nido/compare/main...mejoras) · [Comparar Kyoto](https://github.com/enriquegrx/kyoto/compare/main...mejoras)

## Cambios disponibles para revisar

| Hallazgo | Comportamiento en la rama `mejoras` |
|---|---|
| A01 · Rango de descriptores | El escaneo confirmado incluye ambos extremos de cada rango. Si se amplía, Nido vuelve a revisar el historial conservando las transacciones conocidas. Una prueba comprueba que el pago en el último índice llegue al saldo. |
| A02 · Estado del cifrado | Una conversión incompleta se muestra como pendiente. Se puede reintentar con la misma contraseña después de reiniciar. |
| A03 · Resultado de importación | Nido valida cada entrada antes de guardarla. Devuelve el error de las inválidas y avisa si falta el descriptor de recepción o cambio para empezar el escaneo. |
| A04 · Lectura de filtros | Ante un error de lectura, Kyoto permite comunicar el error o tratar el bloque como posible coincidencia para verificarlo. Nido fija la revisión corregida de Kyoto. |

**Propuesta de interfaz.** En el escritorio 2, el panel Peers ofrece **Automático** y **Solo mi nodo**. La conexión de prueba comprueba la red y los servicios anunciados. En el modo exclusivo, la pérdida de conexión deja a Nido esperando al destino elegido. La vuelta al descubrimiento público requiere seleccionar Automático. El modo preferente con respaldo público y la edición de una lista de nodos quedan como propuestas posteriores.

## Hallazgos pendientes

| Área | Qué conviene cambiar o comprobar |
|---|---|
| A05 · Confianza en los filtros públicos | Evaluar el acuerdo entre proveedores independientes para los filtros del modo automático. El modo de nodo propio tiene un modelo de confianza distinto. |
| A06 y A15 · Servicio Debian | Alinear y documentar el transporte predeterminado de bloques y el puerto RPC con lo que ofrece la app. El paquete del servicio usa el puerto habitual de Bitcoin Core. |
| A07 y A08 · Sincronización | Reflejar en el RPC y en la interfaz cuándo BDK rechaza una actualización o cuándo falla la descarga de cabeceras. |
| A09 · Dependencias | Revisar los avisos RustSec de los lockfiles de Nido y de la app por plataforma y características activas. La coincidencia de una versión por sí sola no demuestra exposición en ejecución. |
| A10 · Compatibilidad RPC | Devolver errores explícitos cuando se solicita información de bloques que Nido desconoce. |
| A11 · Transacciones pendientes | Ampliar la vigilancia del mempool conforme se usan nuevas direcciones. La corrección de A01 cubre las transacciones confirmadas. |
| A12 y A13 · Almacenamiento | Mantener coherente la vista en memoria tras un error de escritura de cabeceras y reservar el directorio de datos para una sola instancia. |
| A14 · Integración continua | El workflow de Kyoto revisado apunta a `master`. Configurarlo para `main` y resolver los resultados de formato y Clippy en ambos proyectos. |
| A16 · Memoria de Kyoto | Acotar la retención de identificadores de bloques cuyo procesamiento ya terminó. |

Las pruebas locales incluyeron nodos P2P simulados en regtest. Queda pendiente una prueba de extremo a extremo con Sparrow y un Bitcoin Core real.

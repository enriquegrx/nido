# NIDO ++ 1.7.6 para macOS

NIDO ++ es un proyecto independiente de [enriquegrx](https://github.com/enriquegrx/nido) basado en [NIDO de Semilla Bitcoin](https://git.semillabitcoin.com/semillabitcoin/nido). Conserva la [licencia MIT](../LICENSE) y añade el bocadillo ++ al nido original. Semilla mantiene sus propias versiones.

## Primer inicio con Sparrow

1. Abre NIDO ++ y elige la red. Para una prueba usa Signet y datos simulados.
2. En Conexiones copia los datos RPC que aparecen en la aplicación. En Sparrow selecciona Bitcoin Core y usa la misma red. Si el puerto preferido está ocupado, utiliza el que muestra la pantalla.
3. Abre la cartera en Sparrow. En Resumen comprueba las cabeceras y en Carteras espera a que termine el escaneo de la cuenta.

| Red | RPC local | Electrum opcional |
| --- | ---: | ---: |
| mainnet | 8337 | 50007 |
| testnet4 | 48337 | 62007 |
| signet | 38337 | 60607 |

## Vista básica y avanzada

La app de macOS abre las ocho vistas de NIDO 1.6 si no hay una preferencia guardada. Si ya elegiste la vista básica, la conserva. La barra básica muestra Resumen, Carteras, Nodo, Conexiones y Actividad. Pulsa **Avanzado** para añadir Explorador, Patrimonio y Sistema en la aplicación de escritorio. Los atajos 6, 7 y 8 también abren la vista avanzada cuando están disponibles. Al volver a la básica desde una de esas vistas se abre Resumen. La preferencia se guarda en el navegador. Cambiar de vista conserva las políticas de red y de acceso.

## Electrum

En Conexiones activa el servidor local si lo necesitas. En Electrum abre Cartera → Información y copia únicamente la clave pública maestra de una cuenta compatible. La interfaz distingue los prefijos de la red principal y las redes de prueba. Comprueba en ambos programas la primera dirección de recepción antes de confirmar. Repite el proceso por cuenta.

Cuando una cuenta está pendiente, las suscripciones válidas de otras cuentas pueden seguir recibiendo avisos. Las solicitudes repetidas se resuelven con el estado del mismo ciclo de la sesión. Un historial pendiente no se comunica como vacío. Con Electrum oficial una petición pendiente prolongada puede agotar el plazo del cliente. Completa el emparejamiento y escaneo antes de abrir varias carteras juntas. La [extensión experimental](../compat/electrum/README.md) solo se activa en regtest.

### Si Electrum pierde una conexión

En **Conexiones → Configurar Electrum** aparece el último cierre observado al leer una sesión con suscripciones pendientes. La hora es local. La duración corresponde a esa conexión y el número de solicitudes pendientes solo incluye las suyas. Si alguna cuenta Electrum estaba escaneando, también se indica. No se puede deducir la causa del cierre ni a qué cuenta pertenecía cada consulta.

La aplicación de macOS conserva un único aviso en memoria durante un máximo de diez minutos. El bloqueo, el modo discreto y la desactivación del servidor lo borran. No se incluyen claves, direcciones ni identificadores. Si la primera dirección que verificas coincide con la de una cuenta ya emparejada, puedes abrir su escaneo directamente.

## Escaneo, reposo y ajustes

- **Carteras** distingue la espera de la VPN de la falta de avance. Si el servicio ha reintentado el escaneo compartido, puedes ver cuánto tiempo ha pasado desde el último reintento. Los umbrales del motor se mantienen en cinco minutos con proveedor de filtros y veinte mientras lo busca.
- **Al despertar el Mac**, la aplicación invalida la muestra de red anterior y solicita datos recientes si la ventana está activa y desbloqueada. Las consultas de estado caducan a los 30 segundos. No se reenvían transacciones ni se cambian permisos o rutas.
- **Copia cifrada de ajustes** muestra qué apartados de una copia verificada difieren de la configuración leída al iniciar la revisión. Esta consulta conserva los ajustes actuales. La copia no contiene las carteras.

## Convivencia con NIDO

En macOS la aplicación usa `io.github.enriquegrx.nidoplusplus`, `/Applications/NIDO ++.app` y `~/Library/Application Support/NIDO ++`. Arranca con perfil nuevo. Conserva el perfil de NIDO, vuelve a conectar los clientes y revisa cifrado, permisos y VPN antes del uso. No hay migración automática. Evita compartir directorios mediante opciones de línea de comandos. Las bóvedas externas siguen siendo las del usuario.

El [canal firmado](actualizaciones-macos.md) usa un formato propio y permanece desactivado sin clave pública de compilación. El instalador puede aplazar el cambio si hay otro proceso de NIDO activo. Los paquetes heredados del servicio Debian conservan rutas y nombres de NIDO. No los instales junto al servicio original.

## Validación antes de distribuir

Ejecuta desde la raíz en macOS con Rust, Node y Chromium instalados.

```sh
cargo test --locked
cargo build --locked --features app --bin neutrino
mkdir -p app/binaries
cp target/debug/neutrino "app/binaries/nido-$(rustc -vV | sed -n 's/^host: //p')"
(cd app && cargo test --locked)
node scripts/test-ui-peers.mjs
node scripts/test-ui-tor-routes.mjs
node scripts/test-ui-desktop.mjs
```

Comprueba también la coexistencia con perfiles temporales, la reanudación tras reposo y las conexiones a VPN y bóvedas en el Mac de destino. La integración con futuras revisiones de Semilla requiere comparar catálogo, RBF con descendientes, estado tras un error de escaneo y dependencias con la revisión publicada.

## Cambios de la 1.7.2

- Al volver de Electrum con la ventana visible se conserva la dirección de verificación si siguen coincidiendo cuenta, tipo y red. Ocultar la página, bloquear, cambiar de cuenta o despertar el equipo invalida la vista previa.
- Conexiones avisa al observar consultas pendientes de forma continua durante 30 segundos. Indica el total actual y el tiempo observado, sin atribuirlo a una petición concreta. El modo privado descarta ese contador. Se mantiene el protocolo de Electrum oficial.
- El Explorador está visible también en navegador al primer inicio. La elección explícita del modo básico sigue teniendo prioridad.
- Tras un minuto sin avance del escaneo se muestra un aviso genérico en modo privado o sin una muestra de red actual.
- En Nodo, abre Copia cifrada de ajustes y verifica una copia de NIDO 1.6 o NIDO ++. Puedes aplicar idioma y zoom individualmente. No se importan carteras, permisos, destinos de red ni puertos.
- El modo Tor habitual usa Tor para bloques de las carteras y envíos. Las cabeceras y filtros pueden viajar directamente. Comprueba el estado de Tor en Conexiones antes de interpretar el avance de las cabeceras.

## Conexión VPN en la 1.7.3 para macOS

En **Nodo → Inicio y seguridad**, elige el proveedor y activa **Conectar VPN al abrir NIDO ++**. Está desactivado inicialmente. Si no guardaste un proveedor, se elige Mullvad cuando solo está instalado Mullvad. Con ambos instalados se prefiere Proton. La selección explícita se conserva.

- Con [Mullvad](https://mullvad.net/en/help/how-use-mullvad-cli) se solicita una conexión mediante la herramienta firmada del proveedor.
- Con [Proton VPN](https://protonvpn.com/support/protonvpn-mac-vpn-application) activa también la conexión automática en los ajustes de Proton. NIDO ++ abre la aplicación. Si ya estaba abierta y desconectada, pulsa **Conexión rápida** en Proton.

Se hace un intento por apertura. Los reinicios internos, la reanudación tras reposo y las desconexiones manuales no fuerzan otro intento. NIDO ++ comprueba los servicios VPN y las rutas predeterminadas antes de actuar. No cierra la VPN al salir. El intento por sí solo no bloquea la sincronización. Activa **Exigir la VPN seleccionada** para pausar el tráfico externo sin túnel.

Con la sesión visible y desbloqueada, pulsa el icono de la barra de menús. Si falta la conexión, el panel ofrece **Abrir Proton VPN** o **Conectar Mullvad**. Si tras 25 segundos el túnel sigue sin verificarse, revisa la aplicación del proveedor. El estado de tráfico en pausa conserva su propio indicador.

## Versión y apagado en la 1.7.4

La bienvenida, la ayuda y el bloqueo indican la versión, la fecha y hora UTC de compilación y la revisión Git cuando está disponible. El signo + al final de la revisión señala cambios locales. La barra lateral amplia conserva los mismos datos. Las compilaciones reproducibles pueden fijar la fecha con SOURCE_DATE_EPOCH.

En macOS, **Apagar NIDO ++** y **⌘Q** piden a Sparrow y Electrum que salgan normalmente. Guarda los cambios pendientes, incluso si abriste esas aplicaciones por separado. Tras cerrarse ambas, NIDO ++ solicita la salida normal de Cryptomator. Atiende sus avisos. Si una cartera no sale en 20 segundos o se detecta otra bóveda de Cryptomator en FSKit, se conserva Cryptomator y aparece una advertencia. Comprueba el bloqueo antes de abandonar el equipo. No se fuerza ningún cierre ni expulsión.

El botón rojo oculta la ventana. El apagado de emergencia, el RPC stop y los reinicios internos no ejecutan el cierre de terceros.

## Descarga de filtros en la 1.7.5

Abre **Nodo → Filtros compactos**. El nodo del almacén sincroniza sus propias cabeceras y verifica las cabeceras de filtros antes de guardar el primer filtro. Verás la altura de cada fase cuando esté disponible. La opción génesis comienza en el primer filtro servido, el de la altura 1.

La velocidad mide únicamente bytes de filtros guardados durante los últimos diez segundos. El tiempo de sesión cuenta desde que se activó el almacén o se inició la aplicación, incluidos los reintentos. Tras un minuto sin avance aparece un aviso. La pausa por VPN tiene su propio mensaje.

El porcentaje cuenta filtros por altura, no gigabytes. Solo se muestra con una altura de referencia sincronizada. «Filtros al día» requiere que la altura guardada coincida con la cadena y que el nodo del almacén haya comprobado la cabecera de filtro final. El cambio no altera los archivos del almacén.

## Descarga y cierre en la 1.7.6

En **Nodo → Filtros compactos** y en el panel de la barra de menús puedes pausar la descarga de filtros durante esta sesión. Las carteras pueden seguir leyendo los filtros guardados y utilizando la red. Al reanudar o al volver a abrir la aplicación, el almacén continúa desde los datos existentes. **Eliminar datos de filtros** requiere una confirmación aparte.

La interfaz muestra el espacio disponible y avisa por debajo de 2 GiB. La gráfica de escritura conserva hasta dos minutos de muestras en memoria. Si la descarga lleva un minuto sin avanzar, usa **Ver diagnóstico**. El porcentaje mide alturas. El aviso de filtros al día necesita las notificaciones activadas, una sesión visible y una transición observada de pendiente a verificada.

Con la sesión desbloqueada y el modo discreto desactivado, el panel muestra cuántas bóvedas de Cryptomator aparecen montadas mediante FSKit para el usuario. Otros tipos de montaje quedan fuera de ese recuento. Comprueba el bloqueo directamente en Cryptomator.

Al usar **Apagar NIDO ++** o ⌘Q, la ventana de cierre muestra primero Sparrow y Electrum y después Cryptomator. Cada fase espera hasta 20 segundos. Si una cartera sigue abierta, se conserva Cryptomator. La salida de emergencia solo apaga NIDO ++. NIDO ++ no recibe las contraseñas de las bóvedas.

# NIDO ++ 1.8.0 para macOS

Proyecto independiente basado en [NIDO de Semilla Bitcoin](https://git.semillabitcoin.com/semillabitcoin/nido). Se conserva el perfil de NIDO ++ 1.7 y el formato de los filtros. Consulta [la guía de conexión](nido-1.7.md) para emparejar Sparrow y Electrum.

## Empezar por Sistema

Activa la vista avanzada y abre **Sistema**. Las aperturas automáticas, el widget y las pausas de viaje son opcionales. Puedes seguir utilizando las carteras manualmente.

1. En **Protección de red** puedes exigir VPN y Tor mediante Fortaleza. **Conectar VPN al abrir** solicita una conexión o abre la aplicación del proveedor. Para esperar al túnel antes de sincronizar, activa también **Exigir VPN**. Se aplica a todas las redes. NIDO ++ no guarda una lista de redes Wi-Fi conocidas. En **Nodo → Inicio y seguridad** puedes activar avisos de pérdida del túnel.
2. En **Arranque coordinado**, selecciona las aplicaciones que quieras abrir al iniciar NIDO ++. La apertura de carteras se limita a mainnet y los puertos habituales, RPC 8337 y Electrum 50007. Comprueba los ajustes de las propias carteras. NIDO ++ no modifica su configuración ni selecciona una cartera. La opción de esperar a Tor requiere que el Tor integrado esté listo.
3. Desbloquea en Cryptomator. Con **Exigir bóvedas y enlaces**, activo por defecto, se comprueba que la bóveda de cada cliente está montada por el usuario mediante FSKit y que su carpeta de carteras o los enlaces admitidos apuntan a ella. Los puntos de montaje esperados son /Volumes/Sparrow Vault y /Volumes/Electrum Vault. No se piden contraseñas de Cryptomator en NIDO ++.
4. Si exiges autorización por sesión, concede el protocolo correspondiente. La apertura automática comprueba la firma y el identificador de las aplicaciones en /Applications. Espera hasta 20 minutos desde el arranque. Un cambio de red o reinicio interno no vuelve a lanzar las aplicaciones.
5. Para terminar usa **Apagar NIDO ++** o ⌘Q. El cierre coordinado pide salir a Sparrow y Electrum antes que a Cryptomator. Atiende los avisos pendientes. El apagado de emergencia deja las otras aplicaciones abiertas.

## Modo viaje

La pausa afecta al almacenamiento de filtros. Otros servicios y carteras pueden seguir usando la red. macOS indica si la conexión es cara o de datos reducidos. La regla de batería se activa con ahorro de energía, aviso de batería o carga del 20 % o inferior sin alimentación externa. El horario usa la hora local del Mac y admite cruzar medianoche. Dos horas iguales permiten la descarga todo el día. Una pausa manual prevalece hasta que la levantes o reinicies.

## Seguimiento

- **Resumen** incluye pantalla completa, con una vista ampliada dentro de la ventana si el sistema no permite pantalla completa. Esc sale del modo ampliado. Pulsa ▶ en el mapa para reproducir las muestras de países de esta sesión. El mapa representa observaciones, no rutas reales.
- **Panel y escritorio** permite elegir las filas visibles y mostrar un panel flotante de AppKit en el escritorio mientras se ejecuta NIDO ++. Se oculta al bloquear o activar privacidad. Se configura desde NIDO ++ y no aparece en la galería de WidgetKit.
- **Centro de seguridad** reúne las observaciones locales de VPN, Tor, bóvedas, DNS, cifrado, directorios y puertos. Una observación aislada no demuestra que todo el tráfico del equipo esté protegido.
- **Historial** muestra tráfico de Bitcoin por día o semana y la última altura de filtros registrada. Las muestras anteriores a la 1.8 pueden carecer de altura. El historial conserva hasta 62 días con datos, por red.
- **Integridad de filtros** comprueba de forma local los filtros guardados al iniciar la revisión. Lee los datos y verifica su encadenamiento con las cabeceras locales. Si falla, indica la altura cuando se conoce. La verificación por sí sola no cambia los archivos ni certifica que la cadena local sea la aceptada por la red. Se puede cancelar.

## Distribución

La [guía del canal firmado](actualizaciones-macos.md) explica cómo preparar la entrega de GitHub. Las compilaciones locales sin canal siguen funcionando sin consultar GitHub. No instales una segunda copia sobre una instancia en ejecución.

## Inicio en la 1.8.1

La ventana muestra una página local de NIDO ++ hasta que el servicio ha terminado de preparar la interfaz. La página de espera no recibe la clave ni el identificador de sesión. El formulario de desbloqueo aparece después de comprobar las cabeceras locales y preparar los servicios. Se conserva la validación del enlace y la prueba de trabajo de cada cabecera.

Para medir exclusivamente la reapertura del índice con 100.000 cabeceras de regtest, ejecuta `cargo test --locked --bin neutrino measure_header_reload -- --ignored --nocapture`. La prueba genera un directorio temporal y no usa el perfil real.

## NIDO ++ Connect en la 1.8.2

[Instalación y prueba](../compat/electrum/CONNECT.md) del complemento opcional para cuentas de firma única de Electrum Qt 4.9.0. El código temporal caduca en 90 segundos. Comprueba la primera dirección antes de importar. Se mantienen los cambios de arranque de la 1.8.1.

## NIDO ++ 1.8.3 para macOS

La pantalla de espera se abre en una ventana separada de la sesión local. La ventana principal recibe la URL del servicio directamente después de verificar las cabeceras. En Sistema → Inicio y reanudación se pueden comparar la altura inicial de filtros y el último registro disponible. Se muestran las cabeceras, las cuentas iniciadas y los fallos de restauración tras el desbloqueo. Exportar tiempos excluye cuentas, direcciones y alturas. Son tiempos del servicio, no del desbloqueo manual ni de la sincronización de Tor.

El panel de escritorio muestra actividad, aplicaciones detectadas y una gráfica de tráfico de la sesión. La estimación de filtros requiere muestras de avance. Una aplicación abierta no demuestra que esté conectada. El botón de diagnóstico copia un resumen al portapapeles. El modo privado oculta el panel.

El guardián de VPN es opcional y requiere tener activada la VPN obligatoria. Tras perder una conexión comprobada, solicita hasta tres reconexiones al proveedor seleccionado. El bloqueo y la reanudación siguen a cargo de la política de red existente. Los avisos requieren permiso de macOS. Una segunda opción solicita el cierre normal de Sparrow y Electrum si la desconexión dura dos minutos. No fuerza el cierre ni desmonta las bóvedas.

La reparación manual solo se ofrece tras una auditoría fallida con una altura concreta. Al confirmar, NIDO ++ detiene el escritor, vuelve a comprobar el daño y el ancla local y copia metadatos, índice, cabeceras de filtros y el tramo afectado a filtros/reparaciones. Comprueba los archivos copiados antes de recortar el tramo y respeta las pausas de descarga. La copia necesita espacio adicional y conserva el tramo retirado, no es una copia independiente de todo el perfil. Una actualización nunca ejecuta esta reparación de forma automática.

[Connect 0.2.0](../compat/electrum/CONNECT.md) incorpora el asistente local y una confirmación cifrada de recepción. Sigue siendo necesario autorizar el complemento en Electrum y comprobar la primera dirección antes de guardar la cuenta.

## 1.8.4 · Diagnóstico de rutas VPN en macOS

La presencia de aplicaciones con espacios en el nombre, como Proton Drive, ya no invalida toda la lectura de conexiones TCP. NIDO ++ comprueba la interfaz del proveedor y su índice al principio y al final de la muestra. Si la interfaz cambia, espera a la siguiente medición. La vista distingue una VPN conectada sin tráfico externo de las rutas aún sin verificar. Una ruta solo se confirma cuando coinciden la interfaz y la dirección de origen. El diagnóstico se limita a las conexiones TCP observadas del servicio.

El servicio consulta sus propios sockets mediante la API de macOS. En el arranque visible, el resumen de las cinco etapas permanece 1,5 segundos tras dibujarse. El servicio sigue trabajando en segundo plano. Los tiempos se pueden consultar en Conexiones y en Sistema.

## 1.8.5 · Reanudación y supervisión en macOS

- Al abrir, NIDO ++ compara la altura de filtros con la última registrada en la misma red. Sin referencia previa no confirma la recuperación. Tras desbloquear, Conexiones y Sistema muestran las alturas. Esta comparación no verifica la integridad del almacén.
- En Resumen → Centro de privacidad se pueden consultar los recuentos de conexiones TCP de NIDO ++ y la antigüedad de la muestra, solicitar una comprobación, pedir conexión al proveedor, exigir VPN con confirmación y acceder a Fortaleza en Sistema. Una solicitud de conexión respeta el túnel activo y puede requerir completar la conexión en la app del proveedor.
- El diagnóstico se ejecuta en segundo plano. Las conexiones cerradas durante la comprobación se descartan. Si cambia la interfaz o su índice, se exige una muestra válida antes de confirmar las rutas.
- El panel flotante muestra la descarga de datos de Bitcoin y la subida TCP observada en conexiones externas presentes en dos lecturas consecutivas. Las conexiones breves pueden quedar fuera. La estimación de tiempo restante utiliza entre cinco y diez muestras y se reinicia al pausar, bloquear o perder la continuidad de las mediciones.
- Sistema muestra los últimos 40 eventos de la sesión en memoria. Solo se registran la hora y el tipo de evento, sin direcciones ni identificadores de cartera. Al cerrar el servicio se borra esta lista.

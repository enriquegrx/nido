# Nido 1.5.0 para macOS

Esta versión reúne el trabajo del cliente de escritorio en una rama de contribución. Las capturas muestran la interfaz de la aplicación con datos de prueba en una red simulada. Los importes, los identificadores y las direcciones de ejemplo carecen de valor operativo.

## ¿Está mi cartera sincronizada?

Al conectar una cartera pueden ocurrir tres cosas distintas. El cliente puede haber establecido una conexión, Nido puede estar al día de cabeceras y, aun así, el escaneo de esa cartera puede seguir pendiente. **Resumen** separa esos estados para que puedas localizar la espera antes de cambiar de servidor o repetir el escaneo.

![Resumen con altura, cuentas, mapa, diagnóstico y tráfico](imagenes/1.5/resumen.png)

| Si observas | Dónde mirar | Qué comprobar |
|---|---|---|
| Electrum indica que está sincronizando | Conexiones | Si la cuenta está emparejada y si tiene consultas pendientes |
| Sparrow muestra un saldo inesperado | Wallets | La fecha de inicio, los rangos de direcciones y los bloques pendientes |
| La actividad se detiene al volver del reposo | Sistema | Si el túnel se ha recuperado y Tor está listo |
| Quieres comprobar una operación | Explorador | Si el historial local cubre el bloque y las entradas anteriores |

Se pueden emparejar varias cuentas de Electrum. Comprueba en cada una la primera dirección de recepción antes de iniciar el escaneo. Mantener el emparejamiento separado por cuenta evita confundir la conexión del programa con la cobertura del historial.

## Qué representa el mapa

Las marcas azules agrupan los peers de Bitcoin. Los anillos violetas corresponden a países de salida comunicados por Tor. Selecciona una bandera para ver las conexiones de ese país y su peso en la vista. **Ampliar** ocupa la ventana. **Esc** vuelve al resumen.

![Mapa ampliado con Alemania seleccionada y filtros de peers y salidas Tor](imagenes/1.5/mapa.png)

El origen del dibujo es simbólico. Las líneas ayudan a comparar países y no describen saltos físicos, servidores VPN ni posiciones exactas. La geolocalización usa datos locales. Una conexión onion puede carecer de país de salida. El historial conserva hasta 180 muestras en memoria, por país y sin direcciones IP. La vista privada y el bloqueo limpian esa vista.

## Comprobar una transacción sin enviarla a terceros

**Explorador** acepta una altura, un hash de bloque o un TXID. Puedes seguir cabeceras anteriores y posteriores, ver las transacciones propias conocidas y revisar entradas, salidas, confirmaciones, tamaño virtual y sustituciones. La comisión se calcula cuando se conocen los importes de las entradas. Si falta información, la interfaz indica la limitación en lugar de inventar un valor.

![Consulta de una transacción simulada con sus entradas y salidas](imagenes/1.5/explorador.png)

Nido es un cliente ligero. La cabecera de un bloque puede estar disponible aunque falten transacciones. Una búsqueda sin resultados solo indica que ese dato no figura en el índice local. Los QR se generan en el Mac para direcciones válidas de la red elegida. Una dirección histórica puede pertenecer a un tercero.

## Un saldo conjunto sin contar dos veces la misma salida

Si Sparrow y Electrum observan la misma cuenta, sumar sus saldos podría duplicar el total. **Patrimonio** identifica cada salida por su transacción e índice. Si los registros discrepan, el total aparece como incierto hasta que las vistas coinciden. Al trasladar fondos entre cuentas incluidas en el conjunto, la variación neta refleja las comisiones.

![Saldo conjunto, gráfico, calendario y agrupación por dispositivo](imagenes/1.5/patrimonio.png)

- Agrupa por dispositivo y personaliza etiquetas, colores e iconos. Guardar los perfiles y las preferencias de aviso requiere el cifrado de Nido.
- El gráfico y el calendario muestran la actividad confirmada por día UTC dentro del historial escaneado. El cambio pendiente se muestra aparte.
- Al terminar la sincronización, puedes exportar CSV o XML compatible con Excel. Incluyen hora UTC, altura, TXID y variación neta en satoshis. Los archivos exportados quedan en Descargas y contienen datos financieros sin cifrar.
- Para alertas de ingresos, activa los avisos generales y elige las cuentas y sus umbrales. El aviso omite importes y direcciones. El modo privado o el bloqueo silencian los avisos de ingresos.

## Elegir cuándo permitir conexiones

**Sistema** agrupa los ajustes que pueden interrumpir una sesión. El modo Fortaleza y la autorización por protocolo son opcionales para que una actualización conserve el funcionamiento anterior.

![Protección de red, clientes, bóvedas, auditoría y consumo del Mac](imagenes/1.5/sistema.png)

| Control | Qué cambia y por qué |
|---|---|
| Fortaleza | Espera al túnel seleccionado y usa el Tor integrado para las conexiones externas del nodo. Evita reanudar por una ruta directa si falta la VPN. Requiere un reinicio de Nido y puede reducir la velocidad. |
| Inicio protegido | Activa el inicio oculto en la sesión de macOS y Fortaleza. La aplicación VPN establece el túnel. Las cabeceras pueden sincronizarse antes de desbloquear las carteras. El primer acceso a las carteras cifradas requiere contraseña. |
| Autorizar por sesión | Al activarlo bloquea los dos protocolos y permite conceder acceso a RPC o Electrum por separado hasta reiniciar. Revocar Electrum desconecta las sesiones. Observar el nombre de un proceso no autentica su identidad. |
| Apagado de emergencia | Pide confirmación, desconecta a los clientes y solicita el cierre normal del nodo para conservar el progreso. Las aplicaciones de las carteras y sus bóvedas se gestionan por separado. |
| Auditoría local | Revisa la escucha TCP del proceso, permisos de directorios, cifrado, canal de actualización y rutas observadas. Las muestras incompletas quedan sin verificar. Una muestra puntual no certifica todo el tráfico del equipo. |

En **Nodo** selecciona Proton VPN o Mullvad VPN. Si usas un proxy externo o un nodo preferido incompatible, resuelve ese ajuste antes de activar Fortaleza. Al desactivarla se recuperan las preferencias anteriores. El inicio oculto se controla también desde **Nodo**. Es posible dejarlo activado sin Fortaleza.

## Bóvedas y barra de menús

La integración con Cryptomator reconoce los montajes FSKit del usuario actual en `/Volumes/Sparrow Vault` y `/Volumes/Electrum Vault`. El panel comprueba los enlaces antes de abrir la aplicación correspondiente. Desbloquea en Cryptomator y sal con **⌘Q** de la cartera antes de bloquear. El desmontaje es individual y no se fuerza cuando falla.

El bloqueo automático al salir depende del agente local independiente `VaultLock`. Nido informa si lo detecta. Instalar la aplicación por sí sola no instala ese agente ni modifica los enlaces de las carteras.

Con un clic en la barra de menús, **Mini Nido** permite consultar el estado sin abrir toda la interfaz. Con clic secundario aparece el menú. El bloqueo oculta los detalles y deja el nodo activo. El modo de ahorro reduce la animación y la frecuencia de actualización de la interfaz con batería o presión térmica.

Las cifras de descarga cuentan cabeceras, filtros y bloques recibidos por Nido. Excluyen el tráfico auxiliar de Tor y del protocolo. Se guardan agregados diarios de hasta 62 días por red. El crecimiento diario necesita al menos 24 horas entre muestras y puede variar tras una sincronización inicial.

## Cómo revisar la propuesta

En macOS con las dependencias de compilación instaladas, ejecuta las pruebas desde la raíz de la rama. Las pruebas de interfaz usan datos sintéticos, Node.js con WebSocket global y un navegador Chromium local.

```sh
cargo test --locked
(cd app && cargo test --locked)
node scripts/test-ui-peers.mjs
node scripts/test-ui-tor-routes.mjs
node scripts/test-ui-desktop.mjs
```

Para regenerar las capturas, define `NIDO_SCREENSHOTS` con la ruta de una carpeta existente al ejecutar la última prueba. El servidor de prueba escucha solo en la interfaz local.

La comprobación con clientes simulados y sockets locales cubre la convivencia de RPC y Electrum, las restricciones por sesión y la ocultación de datos al bloquear. La validación con cada proveedor de VPN, el regreso del reposo y las bóvedas montadas requieren una prueba de integración en el Mac de destino. Las aplicaciones de otros sistemas conservan su propio proceso de compilación.

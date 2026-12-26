# Nido 1.5.1 · macOS

- **Carteras.** La primera operación espera a leer el catálogo. Si el archivo es ilegible, Nido rechaza los cambios para evitar sobrescribirlo. El alta, la retirada y el cambio de fecha de escaneo se confirman en memoria después de guardar. Ante un error, conserva el archivo original y revisa el almacenamiento antes de reintentar.
- **Tor.** Se prueban dos circuitos en paralelo por ronda. Tras el primer éxito se dan hasta dos segundos al segundo circuito. El plazo de espera de las rondas es de 120 segundos. Una respuesta del nodo no acredita la inclusión en la mempool. Si vence el plazo, comprueba el estado de la transacción antes de repetirla.
- **Privacidad y avisos.** Se omiten direcciones en los mensajes de alta y selección de peers y del proxy. Se conserva la referencia de cobros durante una pérdida temporal de sincronía si siguen el mismo motor y umbral. El panel VPN omite los recuentos en formatos de netstat desconocidos.
- **Preferencias.** Tras los permisos de notificaciones y Touch ID se comprueba que la sesión y las preferencias siguen vigentes. Se han actualizado las dependencias y la prueba de cierre de ventana para distinguirla de salir de Nido.

## English

Wallet catalog changes now wait for the initial read and successful storage. An unreadable catalog blocks writes. Tor broadcasts use parallel circuits with bounded waiting. A relay response does not prove mempool admission. Check transaction status before retrying after a timeout.

Peer selection and proxy log messages omit addresses. Receipt tracking survives a temporary sync gap for the same engine and threshold. Unrecognized VPN socket layouts yield unavailable counts. System permission prompts are followed by session and settings checks. Updated dependencies and macOS window-close checks are included.

## Nido 1.6.0 para macOS

La pregunta que guía esta versión es por qué una cartera sigue sincronizando si el nodo ya está al día. La interfaz distingue las cabeceras de Bitcoin del escaneo de cada cartera y lleva al usuario directamente a lo que queda pendiente.

Las siete capturas usan datos simulados. Las rutas del mapa agrupan conexiones por país y el punto de origen es simbólico.

### Resumen · del aviso a la cartera

En este ejemplo las cabeceras están al día, pero una cartera ha revisado el 99,86 % de los filtros. Ese porcentaje mide el avance del escaneo. El botón de estado abre la cartera pendiente o filtra la lista cuando hay varias. «Ver todas» desactiva el filtro. La fila desaparece al terminar y se oculta en modo discreto.

![Resumen · del aviso a la cartera](imagenes/1.6/resumen.png)

### Carteras · revisar antes de reescanear

El detalle muestra desde qué bloque se busca el historial y qué rangos se han revisado. «Reescanear todo» conserva su confirmación y pasa a segundo plano para evitar repetir un trabajo costoso por error. Se mantienen los atajos y se han adaptado los decimales al idioma.

![Carteras · revisar antes de reescanear](imagenes/1.6/wallets.png)

### Mapa · conexiones por país

El mapa y el centro de privacidad siguen juntos en Resumen. Al ampliar el mapa se pueden distinguir los peers de las salidas Tor y consultar el historial por país. Las banderas son orientativas.

![Mapa · conexiones por país](imagenes/1.6/mapa.png)

### Nodo · tráfico y cabeceras

Las gráficas de tráfico se concentran aquí, junto a los peers, sus funciones y sus banderas. Así se puede investigar una espera de red sin confundirla con el progreso de una cartera.

![Nodo · tráfico y cabeceras](imagenes/1.6/nodo.png)

### Sistema · acceso directo a los ajustes

Los accesos a VPN, clientes locales y almacenamiento llevan al control existente. Se mantienen las confirmaciones de los cambios sensibles y el apagado de emergencia.

![Sistema · acceso directo a los ajustes](imagenes/1.6/sistema.png)

### Explorador · consulta local

La consulta utiliza los datos disponibles en el nodo para mostrar entradas, salidas, confirmaciones y comisión. No envía el identificador de la transacción a un explorador externo.

![Explorador · consulta local](imagenes/1.6/explorador.png)

### Patrimonio · cuentas agrupadas

La vista agrupa las cuentas por dispositivo y evita sumar dos veces las salidas compartidas. El gráfico permite revisar la evolución del saldo durante el periodo seleccionado.

![Patrimonio · cuentas agrupadas](imagenes/1.6/patrimonio.png)

### Correcciones incluidas desde la 1.5.1

El catálogo de carteras se lee antes de admitir cambios y una escritura fallida se comunica al cliente. Los envíos por Tor tienen un tiempo de espera limitado. Una respuesta del peer no garantiza la aceptación en la mempool. También se han reducido las direcciones expuestas en los registros y se evitan recuentos engañosos cuando el formato de red no se reconoce.

### Cómo comprobarlo

1. Abrir Resumen con una cartera en escaneo y pulsar el estado. Repetir con varias carteras y volver a la lista completa con «Ver todas».
2. Activar la vista privada y comprobar que la fila de progreso desaparece. Revisar la interfaz en español e inglés y en una ventana estrecha.
3. En Sistema, abrir cada acceso y verificar el destino con el teclado. Comprobar que navegar no modifica ninguna preferencia.

En macOS ARM64 pasaron 410 pruebas de Rust y 20 comprobaciones de interfaz. El servicio instalado se probó en Signet con RPC y Electrum simultáneos en un perfil temporal. No se usaron carteras reales en esa prueba. Esta propuesta de desarrollo sigue pendiente de revisión.

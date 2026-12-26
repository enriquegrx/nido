# Escenarios

Ejecuta los escenarios de uso de Nido tras cada cambio y dice, para cada uno, si funciona y si
va **mejor**, **igual** o **peor** que la línea base (tiempo, pico de memoria, resultado).

## Cómo se ejecuta

Desde la raíz del repositorio:

```bash
scenarios/run.sh                              # una pasada, compara con baseline.json
scenarios/run.sh --update-baseline --runs 3   # reescribe baseline.json con 3 pasadas
scenarios/run.sh --only engine,persistence    # solo algunos escenarios
```

El ejecutor compila `target/debug/neutrino` una vez (`nice cargo build`) y lanza los scripts
`scripts/test-*-regtest.sh` sin modificarlos, **uno tras otro**: todos comparten el puerto RPC
18443 de bitcoind y el directorio `test-regtest/`. Si otro conjunto de regtest ocupa el puerto,
espera hasta `PORT_WAIT_S` segundos (600 por defecto).

En un worktree de git sin `bin/bitcoin-31.1`, el ejecutor lo enlaza desde el checkout principal.

Por escenario mide:

- estado (`pass` / `fail`, según el código de salida del script);
- tiempo de pared en segundos;
- pico de RSS del proceso `neutrino` (`VmHWM` de `/proc/<pid>/status`, máximo entre todos los
  `neutrino` que lance el escenario);
- los recuentos de corrección que el script imprime en su línea `PASS` (`txs`, `balance`, …).

Escribe una línea JSON por escenario en `scenarios/results/<marca de tiempo>.jsonl` (los logs
de cada script quedan en `scenarios/results/<marca de tiempo>/`) e imprime una tabla.

## Escenarios de regtest

| Escenario          | Qué comprueba                                                          |
| ------------------ | ---------------------------------------------------------------------- |
| `engine`           | Una wallet watch-only se recupera con filtros compactos y sus pagos aparecen en el RPC |
| `persistence`      | Con `--data-dir`, al reiniciar se carga la wallet de disco y sigue desde su checkpoint, sin recuperar de nuevo |
| `ranges`           | El `range` de `importdescriptors` se escanea con el fin incluido y por rama (`1000` = `[0,1000]`, `[1499,1500]`), uno mayor de una sola rama reescanea desde el inicio, una entrada inválida falla sola, y tras reiniciar el rango sigue vigilado ya sincronizada |
| `reconnect`        | Una wallet vuelve otro día, tras minarse bloques con Nido parado, y ve el pago nuevo |
| `send-change`      | Un gasto con cambio sale por salida, como en Bitcoin Core, y Sparrow reconoce el cambio |
| `multiwallet`      | Dos pares de descriptores en una wallet: se encuentran y suman los dos  |
| `wallet-states`    | B llega con un nacimiento por debajo del checkpoint de A, ya sincronizada, y se bajan filtros desde B |
| `late-wallet`      | B llega tarde: el nodo compartido no se reinicia y su hueco lo rellena un nodo propio; el gasto de B se ve |
| `store-gap`        | Como `late-wallet`, pero el hueco se lee del almacén de filtros y solo los bloques vienen de la red |
| `gap-resume`       | `late-wallet` con un bloque del relleno que falla: el siguiente intento sigue donde iba, no desde el inicio |
| `store-gap-resume` | `store-gap` con un bloque del relleno que falla: igual, leyendo el almacén desde donde iba |
| `headers-retry`    | Sin cadena de cabeceras al importar, la wallet empieza en su tipo de dirección; la cadena se reintenta hasta tenerla |
| `resume`           | El nodo compartido se reinicia o falla un bloque a mitad de escaneo: sigue donde iba, sin perder pagos, también con una reorganización entre nodos y sin nodo aparte |
| `checkpoint`       | Nido muere (SIGKILL) o se apaga (RPC `stop`) a mitad de una recuperación: al arrancar sigue desde el punto de control guardado, con sus bloques pendientes, y la wallet tiene todos sus pagos, también uno fuera del lookahead |
| `send-no-engine`   | Sin wallets (sin nodo), `sendrawtransaction` da el -9 de Core en lugar de un txid nunca emitido |
| `mempool`          | Un pago sin confirmar al índice 100 aparece por gossip             |
| `rbf`              | Un autoenvío reemplazado por otro con más comisión (los dos por Nido) sale como en Core: antes de minar, el reemplazado con `trusted` false y los dos con `walletconflicts`; minado el reemplazo, el reemplazado a −1 confirmaciones |

## Escenarios con Sparrow

Los escenarios `sparrow-*` manejan un Sparrow Server real en modo terminal dentro de una sesión
de tmux, contra Nido en regtest, y comprueban lo que **muestra Sparrow**: el saldo y el número de
txs de su vista Transactions deben coincidir con la wallet de bitcoind. Cada wallet de Sparrow es
watch-only, creada con el descriptor público de una wallet de bitcoind, que es quien firma los
gastos. El código está en `scenarios/sparrow/` (`harness.py` tiene el driver y `scenarios.py` los
escenarios).

| Escenario              | Qué comprueba                                                          |
| ---------------------- | ---------------------------------------------------------------------- |
| `sparrow-types`        | Wallets `pkh` (1…), `sh(wpkh)` (3…), `wpkh` (bc1q…) y `tr` (bc1p…) con historial previo |
| `sparrow-live`         | Un pago minado con Sparrow abierto aparece con el saldo nuevo           |
| `sparrow-spend`        | Gasto con cambio, y recibos gastados enteros en su mismo bloque (historial y en vivo) |
| `sparrow-opreturn`     | Gastos con OP_RETURN, uno con cambio y un barrido que deja el saldo en 0 |
| `sparrow-nido-restart` | Nido se reinicia con Sparrow abierto, sin bucle de `loadwallet`         |
| `sparrow-next-day`     | Con todo cerrado entra un pago; al reabrir, aparece con 10 confirmaciones |
| `sparrow-two-wallets`  | Una wallet añadida después, con fondos anteriores; las dos cuadran      |
| `sparrow-gap-limit`    | Un pago en el índice 30 no se ve con gap 20; con gap 50 sí, sin escaneo nuevo |
| `sparrow-encrypted`    | Con contraseña no queda en claro ni la xpub ni las salidas; al reabrir, Sparrow recibe -28 hasta la contraseña; olvidarla borra las wallets y, al reabrir Sparrow, las vuelve a importar con el mismo saldo |
| `sparrow-remove-again` | Una wallet borrada en Nido vuelve con el mismo saldo cuando Sparrow se conecta de nuevo (cerrar y abrir la wallet no basta: Cormorant recuerda lo importado mientras dura su conexión) |
| `sparrow-rbf`          | Un autoenvío que Sparrow ya vio, reemplazado por otro con más comisión: Sparrow lo quita del historial y del saldo, antes y después de minar el reemplazo |

Necesitan `tmux` y Sparrow Server. La ruta se toma de `SPARROW_BIN` y, por defecto, es
`~/.local/opt/sparrowserver-2.5.6/Sparrow/bin/Sparrow`. Si falta cualquiera de los dos, el
ejecutor salta estos escenarios y lo avisa; con `--only sparrow-…` termina con error (código 2). Un escenario suelto se lanza con
`python3 -I scenarios/sparrow/scenarios.py <nombre sin sparrow->`.

Para ver Sparrow mientras corre un escenario: `tmux attach -t nido-sparrow`. El log de Sparrow
siempre va a `~/.sparrow/sparrow.log`.

## Veredicto

Cada métrica se compara con la mediana y la dispersión (máximo − mínimo) de la línea base:

- **peor**: el estado empeora, un recuento de corrección cambia, o una métrica supera
  `mediana + max(20 %, 2 × dispersión)`;
- **mejor**: la regla simétrica (`mediana − margen`), o un fallo conocido que pasa a funcionar;
- **igual**: el resto.

El escenario `mempool` exige recibir el pago por gossip antes de minar. Un fallo cuenta como regresión.
La vista de Nido recoge las transacciones anunciadas por sus peers que afectan a los scripts y salidas
conocidos de la wallet. Un peer puede omitir una transacción o anunciarla antes de que Nido conecte.

Código de salida: `0` si nada empeora; `1` si algún escenario va peor o falla sin ser un fallo
conocido; `2` si falla la preparación (compilación, argumentos).

Con una sola pasada en la línea base la dispersión es 0 y el margen es el 20 %. Para métricas
más estables, genera la línea base con `--runs 3` o más.

`--update-baseline --only …` reescribe solo los escenarios de esa pasada. Los demás mantienen su
referencia, y cada uno guarda en `commit` el commit con el que se midió.

## Niveles

| Nivel   | Cuándo           | Estado                    |
| ------- | ---------------- | ------------------------- |
| regtest | en cada cambio   | automático (este script)  |
| signet  | bajo demanda     | manual, aún no construido |
| mainnet | solo a mano      | manual, aún no construido |

## Privacidad

Los descriptores de la wallet real **nunca** entran al repositorio. Los escenarios de regtest
usan un descriptor de prueba fijo; los de mainnet leerán los descriptores de fuera del repo.

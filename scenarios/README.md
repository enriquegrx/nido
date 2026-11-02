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

## Veredicto

Cada métrica se compara con la mediana y la dispersión (máximo − mínimo) de la línea base:

- **peor**: el estado empeora, un recuento de corrección cambia, o una métrica supera
  `mediana + max(20 %, 2 × dispersión)`;
- **mejor**: la regla simétrica (`mediana − margen`), o un fallo conocido que pasa a funcionar;
- **igual**: el resto.

`known-fail` marca un fallo conocido que sigue fallando (hoy, `mempool`: la tx sin confirmar no
llega por gossip). No cuenta como regresión. La lista vive en `KNOWN_FAIL` dentro de `run.sh`.

Código de salida: `0` si nada empeora; `1` si algún escenario va peor o falla sin ser un fallo
conocido; `2` si falla la preparación (compilación, argumentos).

Con una sola pasada en la línea base la dispersión es 0 y el margen es el 20 %. Para métricas
más estables, genera la línea base con `--runs 3` o más.

## Niveles

| Nivel   | Cuándo           | Estado                    |
| ------- | ---------------- | ------------------------- |
| regtest | en cada cambio   | automático (este script)  |
| signet  | bajo demanda     | manual, aún no construido |
| mainnet | solo a mano      | manual, aún no construido |

## Privacidad

Los descriptores de la wallet real **nunca** entran al repositorio. Los escenarios de regtest
usan un descriptor de prueba fijo; los de mainnet leerán los descriptores de fuera del repo.

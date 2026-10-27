# Benchmarks de sincronización Kyoto (P2P puro, signet)

Registro de tiempos de sincronización por descriptor, con Kyoto sincronizando
**solo desde la red P2P** (peers públicos de signet que sirven filtros BIP157/158),
sin depender de ningún nodo propio.

- Motor: `bdk_kyoto 0.18.1` (sobre `bip157 0.8.0`) + `bdk_wallet 3.2.0`.
- Equipo: Ubuntu 24.04 aarch64.
- Red: signet.
- Objetivo: ver cómo se comporta Kyoto pidiendo filtros y bloques, y medir tiempos
  según las características de cada descriptor (tipo de script, nacimiento, tamaño
  de historial, nº de direcciones usadas).

## Descriptores probados

### D1 — wpkh single-sig
- Descriptor: `wpkh([a59e0e76/84h/1h/0h]tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G/<0;1>/*)#25jcmsm4`
- Tipo: BIP84 native segwit (P2WPKH), single-sig, multipath `<0;1>`.
- Nacimiento: no indicado → recovery desde **génesis** (peor caso de escaneo).
- Historial real (hallado por Kyoto): **3 txs**, **0.01188003 BTC**, direcciones de
  recepción usadas 0-9, cambio: ninguna.
- Peers (trusted, públicos con COMPACT_FILTERS): 116.202.84.94, 135.180.99.74,
  170.75.162.231 (signet descubrimiento no conectó solo; ver observaciones).

#### Ejecuciones

| # | fecha | gap (used_scripts) | rango altura | filtros | bloques desc. | txs reales | balance | **tiempo** |
|---|---|---|---|---|---|---|---|---|
| 1 | 2026-10-27 | 1000 | 0 → 328236 | 100% a ~608s | **794** (≈791 falsos +) | 3 | 0.01188003 | **870.1s** |

Desglose corrida #1: descarga+chequeo de todos los filtros ~608s (~10 min) →
descarga de 794 bloques coincidentes ~262s. **Solo 3 de 794 bloques tenían algo
nuestro**: el resto son falsos positivos del filtro con 2000 scripts consultados.

## Resumen de tiempos (se completa al final)

| Descriptor | Tipo | Gap | Historial (txs) | Rango escaneado | Bloques desc. | 1ª sync | Re-sync |
|---|---|---|---|---|---|---|---|
| D1 | wpkh single | 1000 | 3 | 0 → 328236 | 794 (≈791 falsos+) | 870.1s | — |

### Observaciones de comportamiento de Kyoto
- **Descubrimiento de peers en signet: insuficiente.** Por descubrimiento Kyoto no
  conectó a ningún peer en ~3.5 min (seeds dieron nodos caídos). Hubo que sembrar
  3 trusted peers públicos con COMPACT_FILTERS (descubiertos vía getpeerinfo de un
  nodo de referencia, usado solo como "seed", no para datos de wallet). NO es
  bloqueo de egress (mainnet 8333 / ssh 22 / IPv6 443 funcionan). En mainnet el
  descubrimiento debería ir mejor (~11% de nodos sirven filtros), pero el primer
  arranque sin peers conocidos es un riesgo UX real.
- **El gap limit domina el coste.** 2000 scripts consultados → ~794 bloques bajados
  para 3 txs reales (99.6% falsos positivos). Reducir el gap debería reducir
  drásticamente bloques y tiempo. (Pendiente: comparar D1 con gap 100 y 25.)
- **Reparto del tiempo:** ~70% en descarga/chequeo de filtros de toda la cadena,
  ~30% en bajar bloques coincidentes. El escaneo desde génesis es el peor caso;
  con nacimiento conocido se acotaría el rango de filtros.

# UPF-Qos-Ip: Prototipo UPF 5G in eBPF/Rust (Architettura DiffServ Multi-UE)

Prototipo di data plane e control plane per una **UPF 5G** (*User Plane Function*) scritto in **Rust** utilizzando **eBPF (Aya)** e **Linux Traffic Control (HTB + `pfifo` / `fq_codel`)**.

Un unico programma **XDP** full-duplex intercetta il traffico su entrambe le interfacce **N3** (RAN) e **N6** (Data Network), esegue il dispatch direzionale tra flussi Uplink e Downlink, analizza e genera gli header **GTP-U v1** (incluso l'Extension Header *PDU Session Container* `0x85` per il **QFI**) e applica le regole **PDR** (*Packet Detection Rule*), **FAR** (*Forwarding Action Rule*) e **QER** (*QoS Enforcement Rule*) gestite dinamicamente a runtime dal Control Plane.

Il sottosistema QoS adotta il modello canonico **DiffServ DS Boundary Node (RFC 2475 / RFC 3260)** separando nettamente i due livelli:

* **Policing per singolo utente/flusso in XDP:** ogni UE possiede la propria QER con **GBR** e **MBR** dedicati e stato **Dual-GCRA** (*Two-Rate Three-Color Marker*, RFC 2698) su mappe **Per-CPU lock-free**, con marcatura dinamica del DSCP (e protezione *anti-spoofing* + preservazione dei 2 bit ECN).

* **Shaping aggregato per classe di servizio in Linux TC:** un albero gerarchico **HTB** a 8 code foglia (`prio 0..7`, Variante A) gestisce i budget di banda aggregati sull'interfaccia di uscita senza dipendere dai parametri del singolo utente.

## Funzionalità Principali

* **Architettura XDP Modulare e Full-Duplex:**

  * Codice kernel suddiviso in moduli dedicati (`maps`, `net`, `gtp`, `uplink`, `downlink`, `error`) per rispettare i vincoli del verifier eBPF senza *stale pointers* dopo `bpf_xdp_adjust_head`.

  * Singola istanza userspace con doppio attach XDP (`--iface-ran` su N3, `--iface-dn` su N6) e dispatch basato su `IFACE_ROLE_MAP`.

* **Data Plane Uplink e Downlink:**

  * **Uplink (N3** $\rightarrow$ **N6):** parsing catena Ethernet $\rightarrow$ IPv4 $\rightarrow$ UDP $\rightarrow$ GTP-U v1 $\rightarrow$ Extension Headers (`0x85` QFI), guardia *anti-loop* su `FAR.network_instance`, policing per-UE Dual-GCRA, riscrittura DSCP + ricalcolo checksum IPv4 sull'header interno (con preservazione dei 2 bit ECN) e decapsulazione dinamica tramite `bpf_xdp_adjust_head`.

  * **Downlink (N6** $\rightarrow$ **N3):** lookup PDR su IP UE, verifica MTU (`tot_len + 44 <= 1500`), guardia *anti-loop* su `FAR.network_instance`, policing per-UE Dual-GCRA e incapsulazione di 44 byte (`IPv4 + UDP + GTP-U + PDU Session Container 0x85` con `QFI` a 6 bit e DSCP sull'header IPv4 esterno).

* **QoS Enforcement per-UE (Dual-GCRA Lock-Free) & 3GPP Control:**

  * Implementazione dell'algoritmo **Dual-GCRA** (*Theoretical Arrival Time*) in aritmetica a virgola fissa `Q30` (`ns_per_byte = (8e9 << 30) / rate_bps`) su `PerCpuHashMap` (`QER_STATE_MAP`).

  * **Gate Status UL/DL** nella `Qer` (3GPP TS 23.501 §5.8.2.11.4, TS 29.244 §8.2.7): apertura/chiusura istantanea per singola direzione a runtime (`CNT_DROP_GATE`) senza abbattere la sessione.

  * **Network Instance** nella `Far` (3GPP TS 23.501 §5.8.2.11.6, TS 29.244 §8.2.4): risoluzione simbolica (`"n6"`, `"internet"`, `"n3"`, `"ran"`) nel Control Plane verso l'`ifindex` di uscita.

* **Mappatura Standard 5QI** $\rightarrow$ **DSCP** $\rightarrow$ **Linux TC (Variante A):**

  * Traduzione lato Control Plane (`control.rs`) dei **5QI** secondo **3GPP TS 23.501 / TS 29.244**, **IETF RFC 4594 / 2597 / 3246 / 8290** e **GSMA IR.34**.

  * Albero **HTB** su entrambe le interfacce di uscita con compensazione `stab overhead` (`--strip-ul` / `--strip-dl`), `quantum 1514`, qdisc deterministiche `pfifo` per Real-Time/Signaling e `fq_codel` per le classi video ed elastiche, e filtri `u32` con maschera `0xfc`.

* **Control Plane Dinamico & Profili Multi-UE JSON:**

  * Socket UDP asincrono Tokio (`--cp-addr`, default `127.0.0.1:8805`) con comandi JSON (`add_uplink`, `add_downlink`, `update_qer`, `delete_uplink`, `delete_downlink`), validazione preventiva completa e aggiornamento live dei profili senza azzerare i TAT attivi.

  * Caricamento delle sessioni utente all'avvio tramite flag **`--config <path.json>`**.

* **Telemetria Separata UL/DL:**

  * Contatori Per-CPU distinti per direzione (`COUNTERS_UL` / `COUNTERS_DL`, `QFI_COUNTERS_UL` / `QFI_COUNTERS_DL`), eventi GTP-U asincroni su `AsyncRingBuf` (`IP_EVENTS`) e report periodico delle code TC (`veth-n6` e `veth-n3`).

## Architettura del Flusso

```
                        +-------------------------------------+
                        |      Control Plane (Tokio UDP)      |
                        |  --config sessions.json | :8805     |
                        |  5QI -> DSCP | Validazione | Q30    |
                        +------------------+------------------+
                                           |
             +-----------------------------+-----------------------------+
             v                                                           v
+-------------------------+                                 +-------------------------+
|    Data Plane XDP       |                                 |   Linux TC Egress HTB   |
|  (Per-UE / Per-Flusso)  |                                 |  (Aggregato per Classe) |
+-------------------------+                                 +-------------------------+
             |                                                           |
   [Ingress N3 / N6]                                         [Filtri u32 mask 0xfc]
             |                                                           |
             v                                                           +--> 1:11 EF   (0xB8) prio 0 [pfifo 32]
    Lookup PDR & FAR                                                     +--> 1:12 CS5  (0xA0) prio 1 [pfifo 64]
    (Check Gate & NI)                                                    +--> 1:21 AF41 (0x88) prio 2 [fq_codel]
             |                                                           +--> 1:22 AF43 (0x98) prio 3 [fq_codel]
             v                                                           +--> 1:31 AF31 (0x68) prio 4 [fq_codel]
   Dual-GCRA trTCM (UE)                                                  +--> 1:32 AF33 (0x78) prio 5 [fq_codel]
    |-- Rosso (> MBR) -----> XDP_DROP (CNT_DROP_QOS)                     +--> 1:41 AF11 (0x28) prio 6 [fq_codel]
    |-- Giallo (GBR..MBR) -> DSCP Yellow (es. AF43)                      +--> 1:42 CS0  (0x00) prio 7 [fq_codel]
    |-- Verde  (<= GBR) ---> DSCP Green  (es. AF41)
    +-- Non-GBR (PIR = 0) -> DSCP Classe (es. CS5 / AF11 / CS0)
             |
             v
   Decap UL (N3->N6) / Encap DL + QFI (N6->N3) ---> XDP_PASS ---> Linux TC Egress

```

## Mappatura QoS: 5QI $\rightarrow$ DSCP $\rightarrow$ Classi HTB

| 5QI | Servizio 3GPP | Tipo | DSCP Verde | DSCP Giallo | Byte TOS (`0xfc`) | Classe HTB | `prio` | Qdisc Foglia | 
| ----- | ----- | ----- | ----- | ----- | ----- | ----- | ----- | ----- | 
| `1, 3, 65, 82..85` | URLLC / VoNR / Real-Time | GBR (strict) | `EF` (46) | `EF` (46) | `0xB8` | `1:11` (`parent 1:10`) | `0` | `pfifo limit 32` | 
| `5, 69` | IMS / MC Signalling | Non-GBR | `CS5` (40) | `CS5` (40) | `0xA0` | `1:12` (`parent 1:10`) | `1` | `pfifo limit 64` | 
| `2, 67` | Conversational / MC Video | GBR | `AF41` (34) | `AF43` (38) | `0x88` / `0x98` | `1:21` / `1:22` (`1:20`) | `2` / `3` | `fq_codel` | 
| `4, 66` | Buffered Video / MC Data | GBR | `AF31` (26) | `AF33` (30) | `0x68` / `0x78` | `1:31` / `1:32` (`1:30`) | `4` / `5` | `fq_codel` | 
| `6, 7, 8` | Interactive / TCP Gaming | Non-GBR | `AF11` (10) | `AF11` (10) | `0x28` | `1:41` (`parent 1:40`) | `6` | `fq_codel` | 
| `9` / Default | Best-Effort / Non-QoS | Non-GBR | `CS0` (0) | `CS0` (0) | `0x00` | `1:42` (`parent 1:40`) | `7` | `fq_codel limit 200` | 

* **Vincolo di ammissibilità HTB all'avvio:** `ef-rate + sig-rate + af4-rate + af3-rate <= link-rate`, con `af4-gbr <= af4-rate` e `af3-gbr <= af3-rate`. La classe Non-QoS (`1:40`) opera come ramo fratello indipendente sotto la radice `1:`.

## Struttura del Repository

```
upf_QoS_ip/
├── upf_simply_common/src/lib.rs   # Struct condivise #[repr(C)] (Pdr, Far, Qer, QerState, BucketParam, GtpPair) e costanti
├── upf_simply-ebpf/src/           # Data plane XDP nel kernel (no_std)
│   ├── main.rs                    # Entry point #[xdp] e dispatch N3 / N6
│   ├── maps.rs                    # Mappe eBPF (PDR, FAR, QER, QER_STATE Per-CPU, contatori, RingBuf)
│   ├── net.rs                     # Helper parsing L2/L3/L4, enum EsitoPolicing e checksum incrementale
│   ├── gtp.rs                     # Parsing header GTP-U v1 e Extension Headers (QFI 0x85)
│   ├── uplink.rs                  # Pipeline Uplink (policing per-UE, marcatura DSCP+ECN, decap)
│   ├── downlink.rs                # Pipeline Downlink (policing per-UE, encap 44B IP/UDP/GTP-U/QFI)
├── upf_simply/src/                # Loader & Control Plane userspace (Tokio + Aya)
│   ├── main.rs                    # CLI (clap), setup HTB Variante A, loader --config JSON, telemetria
│   └── control.rs                 # Server UDP :8805, validazione 5QI/QFI/Gate/NI, pre-calcolo Q30
├── configs/                       # Profili sessione JSON per-UE
│   ├── sessions_default.json      # Profilo base compatibile con selftest e test_cp_live.py
│   └── sessions_multi_ue.json     # Profilo multi-utente asimmetrico (UE 1 10/20, UE 2 2/5, UE 3 URLLC 5/5)
└── scripts/                       # Topologia netns e suite di validazione automatizzata
    ├── setup_netns.sh             # Creazione namespace ns-gnb / ns-dn e coppie veth-n3 / veth-n6
    ├── upf_ul_selftest.py         # Suite funzionale, policing, burst, recovery e isolamento Uplink
    ├── upf_dl_selftest.py         # Suite funzionale, incapsulazione QFI, policing e isolamento Downlink
    ├── test_cp_live.py            # Test Control Plane live (CRUD, 5QI->DSCP, EF vs CS5, Gate UL/DL, NI)
    └── test_multi_ue.py           # Test multi-UE parallelo con contratti GBR/MBR asimmetrici

```

## Build ed Esecuzione

### 1. Compilazione (Kernel eBPF + Userspace)

```
cargo +nightly xtask build-ebpf
cargo build --release
```

### 2. Configurazione dei Network Namespace

```
sudo bash scripts/setup_netns.sh
```

### 3. Avvio della UPF

**Modalità Multi-UE (`configs/sessions_multi_ue.json`):**

```
sudo ./target/release/upf_simply \
  --iface-ran veth-n3 --iface-dn veth-n6 \
  --link-rate 100 --ef-rate 20 --sig-rate 5 \
  --af4-rate 30 --af4-gbr 15 --af3-rate 30 --af3-gbr 15 \
  --non-qos-rate 10 \
  --strip-ul 14 --strip-dl 58 \
  --config configs/sessions_multi_ue.json
```

**Modalità Regressione (`configs/sessions_default.json`):**

```
sudo ./target/release/upf_simply \
  --iface-ran veth-n3 --iface-dn veth-n6 \
  --link-rate 100 --ef-rate 20 --sig-rate 5 \
  --af4-rate 20 --af4-gbr 10 --af3-rate 20 --af3-gbr 10 \
  --non-qos-rate 10 \
  --strip-ul 14 --strip-dl 58 \
  --config configs/sessions_default.json

```

*(Omettendo `--config`, la UPF si avvia a mappe vuote in ascolto su `127.0.0.1:8805` per il provisioning interamente dinamico via JSON).*

## Esempi di Comandi Control Plane Live (`UDP :8805`)

```
# 1. Aggiunta flusso Uplink con 5QI=2 (AF41/AF43), GBR 10 Mbps, MBR 20 Mbps e Network Instance "n6"
echo '{"cmd":"add_uplink","teid":9999,"far_id":1,"network_instance":"n6","qos":{"five_qi":2,"qer_id":1,"qfi":5,"gbr_mbps":10,"mbr_mbps":20}}' \
  | nc -u -w1 127.0.0.1 8805

# 2. Aggiunta flusso Downlink con incapsulazione GTP-U (TEID 7001, QFI 5) verso gNB
echo '{"cmd":"add_downlink","ue_ip":"10.60.0.1","far_id":2,"peer_ip":"10.0.3.2","peer_teid":7001,"local_ip":"10.0.3.1","network_instance":"n3","qos":{"five_qi":2,"qer_id":2,"qfi":5,"gbr_mbps":10,"mbr_mbps":20}}' \
  | nc -u -w1 127.0.0.1 8805

# 3. Chiusura amministrativa a caldo del solo Gate Uplink (Gate Status UL=closed, DL=open)
echo '{"cmd":"update_qer","five_qi":2,"qer_id":1,"qfi":5,"gbr_ul_mbps":10,"mbr_ul_mbps":20,"gate_ul":"closed","gate_dl":"open"}' \
  | nc -u -w1 127.0.0.1 8805
```

## Validazione Automatizzata

Con `upf_simply` avviata con `configs/sessions_default.json`:

```
sudo taskset -c 2 ip netns exec ns-gnb python3 scripts/upf_ul_selftest.py \
  --mbr 20 --gbr 10 --non-qos-rate 10 --tc-if veth-n6 \
  --green-class 1:21 --yellow-class 1:22 --non-qos-class 1:42 \
  --burst-bytes 15000 --htb-overhead 0

sudo taskset -c 2 ip netns exec ns-dn python3 scripts/upf_dl_selftest.py \
  --mbr 20 --gbr 10 --non-qos-rate 10 --tc-if veth-n3 \
  --green-class 1:21 --yellow-class 1:22 --non-qos-class 1:42 \
  --burst-bytes 15000 --htb-overhead 0

sudo python3 scripts/test_cp_live.py
```

Con `upf_simply` avviata con `configs/sessions_multi_ue.json`:

```
sudo python3 scripts/test_multi_ue.py
```

> **Nota per test Full-Duplex / esecuzione parallela UL + DL (UDP Sink in `ns-dn`):**
> Quando si eseguono contemporaneamente traffico Uplink e Downlink verso lo stesso UE (`10.60.0.1`), i pacchetti UDP decapsulati che raggiungono `ns-dn` sulla porta `5000` senza alcun processo in ascolto inducono il kernel a generare risposte `ICMP Port Unreachable` verso `10.60.0.1`. Poiché tale IP corrisponde alla PDR Downlink attiva su `veth-n6`, gli ICMP rientrano nella UPF, consumano token dal bucket Downlink e sporcano i contatori delle classi TC.
>
> Avviare prima un sink UDP in background dentro `ns-dn`:
>
> ```
> sudo ip netns exec ns-dn python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('0.0.0.0',5000)); [s.recvfrom(2048) for _ in iter(int,1)]" &
> ```
>
> Al termine dei test è possibile terminarlo con `sudo pkill -f "recvfrom"` e `sudo kill -9 $(jobs -p)`

## Roadmap e Prossimi Sviluppi

* \[x\] Parsing GTP-U v1 e decodifica/inserimento dinamico Extension Header (`PDU Session Container 0x85`, QFI).

* \[x\] Architettura XDP modulare, mappa PDR/FAR/QER e telemetria asincrona (`AsyncRingBuf` + contatori Per-CPU).

* \[x\] Decapsulazione Uplink e incapsulazione Downlink (44B) con calcolo checksum IPv4.

* \[x\] Policing bidirezionale Dual-GCRA (*trTCM*) lock-free Per-CPU con marcatura dinamica DSCP, *anti-spoofing* ed ECN preservation.

* \[x\] Mappatura standard 3GPP 5QI $\rightarrow$ DSCP $\rightarrow$ Linux TC HTB Variante A (`pfifo` su EF/CS5, `fq_codel` su AF4x/AF3x/AF11/CS0).

* \[x\] Control Plane dinamico UDP/JSON (`control.rs`), Gate Status UL/DL e Network Instance.

* \[x\] Supporto Multi-UE con profili sessione per-utente via `--config <path.json>` e disaccoppiamento dei budget aggregati TC (`test_multi_ue.py`).

* \[ \] **Fast-Path Routing (`XDP_REDIRECT` + `bpf_fib_lookup`):** modalità opzionale `--fast-path` per l'inoltro diretto tra interfacce bypassando lo stack IP Linux.

* \[ \] **Pulizia dell'hot-path per benchmark:** feature Cargo opzionale (`telemetry`) per escludere a compile-time log `info!` e scritture per-pacchetto su `IP_EVENTS`.

* \[ \] **Aggiornamento dinamico delle classi HTB (`tc class change`):** riallineamento automatico dei budget aggregati di classe su aggiunta/rimozione/modifica live delle sessioni.

* \[ \] **Benchmark ad alte prestazioni con TRex:** caratterizzazione throughput (Mpps/Gbps) e latenza confrontando `XDP_PASS + TC` e `--fast-path`.
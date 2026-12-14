# UPF-Qos-Ip: Prototipo UPF 5G in eBPF/Rust (Architettura Modulare)

Prototipo di data plane e control plane leggero per una **UPF 5G** (User Plane Function) scritto in **Rust** utilizzando **eBPF (Aya)** e **Tokio**.

Un singolo programma **XDP** agganciato simultaneamente alle interfacce **RAN** (N3) e **Data Network** (N6) intercetta il traffico in modalità **Full-Duplex**, esegue il dispatch tra flussi Uplink e Downlink in base all'interfaccia di ingresso (`ingress_ifindex`), analizza gli header GTP-U (inclusi gli Extension Headers per ricavare il **QFI**) e applica le logiche di routing, gating e QoS basate sulle tabelle **PDR** (Packet Detection Rule), **FAR** (Forwarding Action Rule) e **QER** (QoS Enforcement Rule) caricate in mappe eBPF.

Lo userspace espone un **Control Plane asincrono su UDP/JSON** (porta standard PFCP `8805`) che opera secondo i principi dell'interfaccia 3GPP N4 (**TS 29.244 §8.2.4 / §8.2.7 / §8.2.27**): valida le policy 5QI/QFI, risolve le **Network Instance** simboliche negli `ifindex` reali, gestisce il **Gate Status UL/DL**, traduce la mappatura **5QI** $\rightarrow$ **DSCP** (allineata a **3GPP TS 23.501**, **IETF RFC 2474/2475/3260/2597/2698/3246/4594/8100** e **GSMA PRD IR.34**) e aggiorna le mappe eBPF a runtime senza interrompere il data plane.

> 🚀 **Stato:** Prototipo **Full-Duplex multi-classe** validato funzionalmente a **0 FAIL** su singola istanza UPF in topologia a namespace (`veth`). L'architettura ibrida **XDP + Linux TC** integra **Gate Status UL/DL** (su flussi GBR e Non-GBR), **Network Instance** su FAR, policing **trTCM (Dual GCRA)** lock-free (incluso il cap MBR opzionale per SDF su Non-GBR), marcatura attiva **DSCP con anti-spoofing e preservazione ECN**, e doppio shaper **HTB** a **4 macro-classi** (**8 code foglia**, `prio 0..7`, `quantum 1514`) con discipline foglia differenziate (`pfifo` corta per `EF` e `CS5`, `fq_codel` per `AF4x`, `AF3x`, `AF11` e Best-Effort). La QoS è stata verificata su singolo core per direzione; il comportamento multi-CPU è documentato tra i [limiti noti](#️-limiti-noti).

## ✨ Funzionalità Attuali

* **UPF Full-Duplex (Singola Istanza N3 + N6):** Un unico programma XDP viene caricato una sola volta e agganciato contemporaneamente alle interfacce `--iface-ran` (RAN) e `--iface-dn` (DN). Il dispatch identifica la sorgente leggendo `ingress_ifindex` e consultando `IFACE_ROLE_MAP` (`IFACE_ROLE_RAN` / `IFACE_ROLE_DN`), in aderenza al concetto 3GPP di *Source Interface*.

* **Control Plane Dinamico Asincrono (Mini-PFCP su UDP/JSON):** Il modulo `control.rs` esegue un listener Tokio `UdpSocket` (default `127.0.0.1:8805`) che condivide in sicurezza le mappe eBPF tramite `ControlState` (`Arc<Mutex<...>>` con ownership acquisita via `take_map`, più la tabella read-only `Arc<StdHashMap<String, u32>>` per le Network Instance). Supporta inserimento, aggiornamento QoS/Gate live (senza azzerare i TAT dei flussi attivi), declassamento a Non-QoS (`0/0`) e rimozione delle sessioni tramite comandi JSON, rispondendo con esiti strutturati `{"ok": bool, "message": "..."}`. Le scritture seguono l'ordine sicuro `QER_STATE -> QER -> FAR -> PDR` (inverso in cancellazione) per garantire consistenza con i lettori lock-free in XDP.

* **Gate Status UL/DL nella QER (TS 23.501 §5.8.2.11.4, TS 29.244 §8.2.7):** Ogni `Qer` integra `gate_ul` e `gate_dl` (`GATE_OPEN = 0`, `GATE_CLOSED = 1`) riutilizzando 2 byte del padding strutturale esistente (zero byte aggiuntivi in memoria). In XDP (`police_ul` / `police_dl`), il controllo del Gate viene eseguito **prima** sia del bypass Non-GBR (`pir == 0`) sia del Dual GCRA: un gate chiuso scarta istantaneamente i pacchetti con `EsitoPolicing::GateClosed` $\rightarrow$ `XDP_DROP` (contatore dedicato `CNT_DROP_GATE`) senza consumare token né decapsulare/incapsulare, consentendo di aprire o chiudere indipendentemente UL e DL a caldo tramite `update_qer`.

* **Network Instance nella FAR (TS 23.501 §5.8.2.11.6, TS 29.244 §8.2.4):** Il Control Plane mantiene una tabella userspace (`StdHashMap<String, u32>`) che traduce gli alias simbolici 3GPP/DNN (`"n6"`, `"internet"`, `<iface_dn>` $\rightarrow$ `ifindex_dn`; `"n3"`, `"ran"`, `<iface_ran>` $\rightarrow$ `ifindex_ran`) nell'`ifindex` numerico salvato in `Far.network_instance`. I nomi sconosciuti vengono rifiutati prima di toccare le mappe eBPF. Nel data plane XDP (`FAR_FORWARD`), una guardia anti-loop verifica che `far.network_instance != 0 && far.network_instance != ingress_ifindex` (in caso contrario `CNT_DROP_FAR` + `XDP_DROP`). Mantenendo l'attuale percorso `XDP_PASS + TC`, non si invoca `bpf_redirect` (che bypasserebbe le qdisc egress HTB), lasciando però `Far.network_instance` già pronto come `ifindex` reale per la futura modalità `--fast-path`.

* **Mappatura Multi-Classe 5QI** $\rightarrow$ **DSCP (3GPP / IETF / GSMA):** Coerentemente con **3GPP TS 29.244 §8.2.27**, il kernel XDP non contiene tabelle di mappatura né esegue lookup aggiuntivi: il Control Plane traduce il `5qi` nella coppia `(dscp_green, dscp_yellow)` e la memorizza direttamente nella `Qer` (mantenendo `qfi` indipendente e validato nel range a 6 bit `0–63`).

* **Architettura XDP Modulare:** Codice kernel separato in moduli logici (`net`, `gtp`, `uplink`, `downlink`, `maps`), privo di puntatori invalidi (*stale pointers*) dopo le chiamate a `bpf_xdp_adjust_head`.

* **Parsing XDP e Gestione Errori Unificata per Direzione:** Validazione della catena Ethernet $\rightarrow$ IPv4 $\rightarrow$ UDP $\rightarrow$ GTP-U v1. Gli errori sono mappati tramite `Result<T, u32>` e instradati automaticamente dall'entrypoint XDP nella mappa contatori della direzione corretta (`COUNTERS_UL` o `COUNTERS_DL`).

* **Decapsulazione Uplink & Incapsulazione Downlink:** Rimozione e aggiunta dinamica di header (IPv4, UDP, GTP-U ed Extension Headers) con ricalcolo del checksum IPv4. In downlink l'IP interno può essere lungo al massimo **1456 B** (outer = 1500 B): oltre tale soglia il pacchetto non viene incapsulato e incrementa `CNT_ERR` in `COUNTERS_DL`.

* **Gestione Extension Headers:** Decodifica iterativa in ingresso (Uplink), anche con catene di più extension header, ed emissione in uscita (Downlink) del container `0x85` (*PDU Session Container*) con il **QFI** a 6 bit (`qfi & 0x3F`) letto dalla QER.

* **Rate Limiting in XDP (trTCM / Dual GCRA per-CPU) & Gestione Non-GBR:** Superato il controllo del Gate, XDP calcola il costo temporale `ip_tot_length * ns_per_byte` (in aritmetica a virgola fissa Q30) e aggiorna i TAT (*Theoretical Arrival Time*) per il CIR (GBR) e il PIR (MBR):

  * **Gate Chiuso** (`gate_ul == GATE_CLOSED` / `gate_dl == GATE_CLOSED`): Scarto immediato `XDP_DROP` con incremento di `CNT_DROP_GATE`, valido sia per flussi GBR sia per Non-GBR, senza alterare i TAT.

  * **Rosso** ($> \text{MBR}$): Il nuovo TAT di picco eccede la burst tolerance. XDP esegue `XDP_DROP` (`CNT_DROP_QOS`) senza aggiornare alcun TAT.

  * **Policing MBR su Non-GBR** ($\text{GBR} = 0$, $\text{MBR} > 0$): Se il pacchetto rispetta il PIR e `cir.ns_per_byte == 0`, XDP salta il test CIR/Giallo, aggiorna solo `tat_pir` e applica `qer.dscp_green` (emulando il cap MBR per SDF opzionale di TS 23.501, es. su `5QI = 5`).

  * **Giallo** ($\text{GBR} < \text{rate} \le \text{MBR}$): Eccede il CIR ma non il PIR. Aggiorna solo il TAT di picco e applica `qer.dscp_yellow` (Drop Precedence 3 secondo **RFC 2597**, es. `AF43` o `AF33`). Per i profili `EF` (**RFC 3246**) vige policing stretto con $\text{GBR} = \text{MBR}$ (nessun declassamento giallo).

  * **Verde** ($\le \text{GBR}$): Rispetta la banda garantita. Aggiorna entrambi i TAT e applica `qer.dscp_green`.

  * **Non-GBR / Non-QoS senza cap** (`qer_id == 0` oppure `pir == 0`): Bypassa il Dual GCRA, incrementa `CNT_NON_QOS` e applica il codepoint previsto (`qer.dscp_green` per i 5QI Non-GBR come `CS5` o `AF11`, `DSCP_BE = 0` per `5QI = 9` o sessioni `qos: null`).

* **Marcatura Attiva DSCP, Anti-Spoofing e Preservazione ECN:** XDP riscrive attivamente i 6 bit DSCP per **tutti** i pacchetti inoltrati (Verdi, Gialli e Non-QoS), impedendo ai terminali di falsificare la priorità del traffico (anti-spoofing, **RFC 2474 §7.1**). In Uplink (`mark_dscp_checksum_ipv4hdr`) vengono preservati i 2 bit **ECN** originali dell'IP interno (**RFC 3168**) e il ricalcolo del checksum viene saltato se il DSCP coincide già; in Downlink (`encap_dl`) il DSCP viene scritto sull'header IPv4 esterno ignorando il TOS del pacchetto interno (*Pipe Model*, **RFC 2983**).

* **Traffic Control (TC) Shaping Multi-Classe Bidirezionale (Variante A — 8 Foglie `prio 0..7`):** Il loader configura automaticamente su entrambe le interfacce di egress (`iface_dn` per l'Uplink, `iface_ran` per il Downlink) un albero HTB simmetrico a **4 macro-classi** (*Treatment Aggregates* secondo **GSMA PRD IR.34** e **RFC 8100**) suddiviso in **8 code foglia** (`prio 0..7`) con `quantum 1514` esplicito su tutte le classi (eliminando i warning `sch_htb` al variare dei rate) e filtri `u32` a maschera **`0xfc`** (ECN-safe):

  * **Isolamento `EF` vs `CS5` sotto `1:10`:** La macro-classe `1:10` (`rate = ceil = ef-rate + sig-rate`) separa fisicamente `1:11` (`EF`, `prio 0`, `rate = ceil = ef-rate`, `pfifo limit 32`) da `1:12` (`CS5`, `prio 1`, `rate = ceil = sig-rate`, `pfifo limit 64`), impedendo a eventuali picchi di segnalazione di erodere la banda o la latenza di `EF` (**RFC 3246 §2.1**, **RFC 4594 §4.1–4.2**).

  * **Isolamento QoS vs Non-QoS:** Il ramo QoS (`1:1`) e il ramo Non-GBR/Best-Effort (`1:40`) restano disaccoppiati alla radice `1:`.

* **Allineamento delle Unità HTB (`--strip-bytes-ul` / `--strip-bytes-dl`):** Il policer XDP misura l'IP interno, mentre l'HTB conta di default l'intero frame. Le opzioni `--strip-bytes-ul` (default **14 B**: Ethernet su N6) e `--strip-bytes-dl` (default **58 B**: Ethernet + 44 B di outer IP/UDP/GTP-U/Ext su N3) installano una size table `stab overhead -N` sulle qdisc root, allineando al singolo byte le misure tra XDP e TC (in linea con **RFC 3246 §2.2**). Impostando `0` si ottiene l'HTB standard.

* **Telemetria Separata e Report Tabellare:** Eventi GTP-U (`GtpPair`) tramite `RingBuf`; ogni 5 secondi e alla chiusura (`Ctrl+C`), lo userspace stampa una tabella affiancata (`Uplink | Downlink | Totale`) per i contatori XDP (inclusi `pkts Non-QoS` e `drop (Gate)`) e per ogni QFI attivo, seguita ogni 30 secondi e in chiusura dalle statistiche `tc -s class` di entrambe le interfacce di uscita.

## 🎯 Mappatura 5QI $\rightarrow$ DSCP $\rightarrow$ Classi TC (Variante A)

La tabella seguente combina **3GPP TS 23.501** (profili 5QI), **IETF RFC 4594 / 3246 / 2597 / 2698 / 8100** (classi DiffServ, EF, Drop Precedence AF, trTCM e Treatment Aggregates) e **GSMA PRD IR.34** (aggregazione in 4 macro-classi di trasporto):

| 5QI (TS 23.501) | Servizio tipico e Risorsa | Classe DiffServ | DSCP Verde (TOS) | DSCP Giallo (TOS) | Foglia HTB (`prio`) & Qdisc | Comportamento in XDP |
| ----- | ----- | ----- | ----- | ----- | ----- | ----- |
| `82–85`, `1`, `3`, `65` | URLLC, VoNR, Real-Time Gaming, MC Voice (*GBR / DC-GBR*) | Expedited Forwarding (`EF`) | `EF` / `46` (`0xB8`) | — *(strict)* | `1:11` (`prio 0`) `pfifo limit 32` | Gate check $\rightarrow$ $\text{GBR} = \text{MBR}$ obbligatorio: conforme $\rightarrow$ `EF`, eccedente $\rightarrow$ `XDP_DROP` |
| `5`, `69` | IMS / Mission-Critical Signalling (*Non-GBR*) | Signalling (`CS5`) | `CS5` / `40` (`0xA0`) | — *(Non-GBR)* | `1:12` (`prio 1`) `pfifo limit 64` | Gate check $\rightarrow$ bypass trTCM (`pir == 0`) oppure cap MBR opzionale (`cir == 0, pir > 0`), marcatura `CS5` |
| `2`, `67` | Conversational / MC Video (*GBR*) | Multimedia Conf. (`AF4x`) | `AF41` / `34` (`0x88`) | `AF43` / `38` (`0x98`) | `1:21` (`prio 2`) / `1:22` (`prio 3`) `fq_codel` | Gate check $\rightarrow$ trTCM 3 colori: Verde `AF41`, Giallo `AF43`, Rosso `XDP_DROP` |
| `4`, `66` | Buffered Video / MC Data (*GBR*) | Multimedia Stream. (`AF3x`) | `AF31` / `26` (`0x68`) | `AF33` / `30` (`0x78`) | `1:31` (`prio 4`) / `1:32` (`prio 5`) `fq_codel` | Gate check $\rightarrow$ trTCM 3 colori: Verde `AF31`, Giallo `AF33`, Rosso `XDP_DROP` |
| `6`, `7`, `8` | Video TCP / Interactive (*Non-GBR*) | High-Throughput Data (`AF11`) | `AF11` / `10` (`0x28`) | — *(Non-GBR)* | `1:41` (`prio 6`) `fq_codel` | Gate check $\rightarrow$ bypass trTCM (`pir == 0`) o cap MBR opzionale, shaper isolato `1:40` |
| `9` *(o `qos: null`)* | Default Internet / Best-Effort (*Non-GBR*) | Standard (`CS0`) | `CS0` / `0` (`0x00`) | — *(Non-GBR)* | `1:42` (`prio 7`, `default 42`) `fq_codel limit 200` | Gate check *(se QER presente)* $\rightarrow$ bypass trTCM, shaper isolato `1:40` |

### Scelta delle Leaf Qdisc (`pfifo` vs `fq_codel`)

Le discipline foglia dell'albero HTB sono differenziate in base alla natura del traffico (**RFC 3246**, **RFC 4594**, **RFC 8290**):

* **`pfifo limit 32` su `1:11` (`EF`):** Il traffico `EF` è inelastico e già policed a monte in XDP (`GBR == MBR`). Una coda FIFO pura e corta garantisce un termine di errore $E_p$ deterministico (evitando il riordinamento DRR tra micro-flussi di `fq_codel`), evita l'AQM sconsigliato da RFC 4594 §4.1 e assorbe senza scarti il burst legittimo (`15.000 B`, pari a 15–30 pacchetti).

* **`pfifo limit 64` su `1:12` (`CS5`):** Coerentemente con RFC 4594 §4.2, la segnalazione IMS/MC dispone di banda dedicata (`--sig-rate`) senza AQM; il limite a 64 pacchetti assorbe i micro-picchi impulsivi di segnalazione confinando eventuali flood esclusivamente in `1:12`.

* **`fq_codel` su `1:21`, `1:22`, `1:31`, `1:32`, `1:41`, `1:42`:** Per i flussi adattivi (`AF4x`, `AF3x`) ed elastici TCP/Best-Effort (`AF11`, `CS0`), `fq_codel` fornisce Active Queue Management (AQM) contro il *bufferbloat* ed equità tra micro-flussi. Sulla foglia Best-Effort `1:42` è impostato `limit 200` per contenere la coda massima sotto saturazione prolungata.

## 🏗️ Architettura del Flusso

```text
                            [ Control Plane UDP/JSON ]
                         Tokio UdpSocket (127.0.0.1:8805)
                5QI -> (dscp_green, dscp_yellow) + Validazione Policy
                Network Instance (StdHashMap -> ifindex) + Gate UL/DL
                     add / update_qer / delete -> Arc<Mutex<Maps>>
                                        │
                    (aggiornamento runtime mappe PDR/FAR/QER)
                                        ▼
 gNB (N3) ──GTP-U/IP──▶ iface-ran ──┐          ┌── iface-dn ◀──IP UE── DN (N6)
                                    ▼          ▼
                    [ Programma XDP Unico (main.rs) ]
                      Lookup ingress_ifindex in IFACE_ROLE_MAP
                                  Eth -> IPv4
                                  /          \
                       (IFACE_ROLE_RAN)   (IFACE_ROLE_DN)
                              /                  \
                   UDP dport == 2152?             │
                       SÌ │  NO -> PASS           │
                          ▼                       ▼
                  [ MODULO UPLINK ]      [ MODULO DOWNLINK ]
            Estrazione iterativa QFI       Lookup IP UE in DL_PDR_MAP
            Evento su RingBuf                     │
                       │                          ├─ Lookup QER_MAP (QFI)
      UL_PDR_MAP[TEID] ┤                          ├─ FAR Action (DROP/FWD)
       FAR_MAP[far_id] ┴─ DROP / FWD              └─ Check Network Instance
       + Check Network Instance (anti-loop)          (anti-loop: != 0, != in)
                       │                          │
        [ Gate UL + Policing UL ]        [ Gate DL + Policing DL ]
         gate_ul == CLOSED -> DROP        gate_dl == CLOSED -> DROP
         GBR -> Green/Yellow/Red          GBR -> Green/Yellow/Red
         Non-GBR (cir=0, pir>0) -> MBR    Non-GBR (cir=0, pir>0) -> MBR
         Non-GBR (pir=0) / No-QER -> Byp  Non-GBR (pir=0) / No-QER -> Byp
                       │                          │
      [ Marcatura DSCP su IP int ]       [ Incapsulazione 44 B + QFI 0x85 ]
       (anti-spoofing, ECN intatto)      (DSCP su IP ext + Checksum IPv4)
                       │                          │
           [ Decapsulazione ]                     │
         (adjust_head positivo)                   │
                       │                          │
               COUNTERS_UL / QFI_UL       COUNTERS_DL / QFI_DL
                   XDP_PASS                   XDP_PASS
                       │                          │
 ══════════════════════▼══════════════════════════▼═════════════════════════
        [ TC Egress UL: veth-n6 ]        [ TC Egress DL: veth-n3 ]
      HTB default 42 + stab -14 B      HTB default 42 + stab -58 B
       (quantum 1514 su tutte le classi, filtri u32 con maschera 0xfc)
                       │
         ┌─────────────┴───────────────────────────────────┐
         ▼                                                 ▼
   [ Root QoS 1:1 (link_rate) ]                [ Root Non-QoS 1:40 (non_qos_rate) ]
    ├── 1:10 (ef_rate + sig_rate)                        ├── 1:41 (prio 6)  AF11 0x28
    │    ├── 1:11 (prio 0, ef_rate)  EF  0xB8 [pfifo 32] └── 1:42 (prio 7)  CS0  0x00
    │    └── 1:12 (prio 1, sig_rate) CS5 0xA0 [pfifo 64]     (fq_codel limit 200)
    ├── 1:20 (mbr)
    │    ├── 1:21 (prio 2, gbr)      AF41 0x88 [fq_codel]
    │    └── 1:22 (prio 3, 1%)       AF43 0x98 [fq_codel]
    └── 1:30 (mbr)
         ├── 1:31 (prio 4, gbr)      AF31 0x68 [fq_codel]
         └── 1:32 (prio 5, 1%)       AF33 0x78 [fq_codel]
         │                                                 │
         ▼                                                 ▼
     DN (ns-dn) / gNB (ns-gnb)                 DN (ns-dn) / gNB (ns-gnb)
```

## 🗺️ Mappe eBPF

| Nome Mappa | Tipo | Chiave | Valore | Scopo |
| ----- | ----- | ----- | ----- | ----- |
| `IFACE_ROLE_MAP` | `HashMap` | `ifindex` (`u32`) | Ruolo (`u8`: `RAN` / `DN`) | Dispatch Full-Duplex basato sull'interfaccia di ingresso |
| `UL_PDR_MAP` | `HashMap` | TEID (`u32`) | `Pdr { far_id, qer_id, outer_hdr_removed }` | Regole di forwarding Uplink |
| `DL_PDR_MAP` | `HashMap` | IP UE (`u32`) | `Pdr { far_id, qer_id, outer_hdr_removed }` | Regole di forwarding Downlink (routing IP) |
| `FAR_MAP` | `HashMap` | `far_id` (`u32`) | `Far { action, outer_hdr_creation, peer_ip, peer_teid, local_ip, network_instance }` | Azione (`FORWARD`/`DROP`), parametri del tunnel e `ifindex` egress della Network Instance |
| `QER_MAP` | `HashMap` | `qer_id` (`u32`) | `Qer { qfi, five_qi, dscp_green, dscp_yellow, gate_ul, gate_dl, cir_ul, pir_ul, cir_dl, pir_dl }` | Profilo 5QI/DSCP, stato Gate UL/DL e parametri QoS (`ns_per_byte` Q30 e `burst_tolerance_ns`) |
| `QER_STATE_MAP` | `PerCpuHashMap` | `qer_id` (`u32`) | `QerState { tat_cir_ul, tat_pir_ul, tat_cir_dl, tat_pir_dl }` | Stato dei TAT del Dual GCRA, lock-free |
| `COUNTERS_UL` | `PerCpuArray` | indice (`u32`) | `u64` | Statistiche ed errori del ramo Uplink (inclusi `CNT_NON_QOS` e `CNT_DROP_GATE`) |
| `COUNTERS_DL` | `PerCpuArray` | indice (`u32`) | `u64` | Statistiche ed errori del ramo Downlink (inclusi `CNT_NON_QOS` e `CNT_DROP_GATE`) |
| `QFI_COUNTERS_UL` | `PerCpuArray` | valore QFI (`u32`) | `u64` | Conteggio pacchetti per QFI (`0–63`) in Uplink |
| `QFI_COUNTERS_DL` | `PerCpuArray` | valore QFI (`u32`) | `u64` | Conteggio pacchetti per QFI (`0–63`) in Downlink |
| `IP_EVENTS` | `RingBuf` | – | `GtpPair` | Eventi GTP-U (message type, TEID, QFI) verso userspace |

*(Gli indirizzi IPv4 e i TEID vengono convertiti in Host Byte Order prima del lookup. Nella struct `Qer`, i campi `qfi`, `five_qi`, `dscp_green`, `dscp_yellow`, `gate_ul`, `gate_dl` e `_pad: [u8; 2]` occupano esattamente 8 byte allineati prima dei quattro `BucketParam`; nella struct `Far`, `network_instance: u32` porta la dimensione a 20 byte preservando l'allineamento a 4 byte.)*

## 🎛️ Control Plane Dinamico (Mini-PFCP su UDP/JSON)

Il control plane rimane in ascolto sull'indirizzo passato via `--cp-addr` (default `127.0.0.1:8805`) e accetta datagrammi JSON mappati sull'enum `ControlCommand` (`"cmd"`):

| Comando (`cmd`) | Funzione | Campi principali |
| ----- | ----- | ----- |
| `add_uplink` | Crea/aggiorna sessione UL | `teid`, `far_id`, `far_action` (`forward`/`drop`), `outer_hdr_removed`, `network_instance` (opzionale, default `ifindex_dn`), `qos` (opzionale: `five_qi`, `qer_id`, `qfi`, `gbr_mbps`, `mbr_mbps`, `burst_bytes`, `gate_status` default `"open"`) |
| `add_downlink` | Crea/aggiorna sessione DL | `ue_ip`, `far_id`, `far_action`, `peer_ip`, `peer_teid`, `local_ip`, `outer_hdr_creation`, `network_instance` (opzionale, default `ifindex_ran`), `qos` (opzionale) |
| `update_qer` | Aggiorna QoS e Gate a runtime | `five_qi` (opzionale), `qer_id`, `qfi`, `gbr_ul_mbps`, `mbr_ul_mbps`, `gbr_dl_mbps`, `mbr_dl_mbps`, `burst_bytes`, `gate_ul` (default `"open"`), `gate_dl` (default `"open"`) |
| `delete_uplink` | Rimuove PDR UL | `teid` |
| `delete_downlink` | Rimuove PDR DL | `ue_ip` |

### Validazione preventiva delle policy

Prima di qualsiasi scrittura sulle mappe eBPF, `apply_command` applica le seguenti guardie (restituendo `{"ok": false, "message": "..."}` in caso di violazione):

* **Risoluzione `network_instance`:** se specificata nel JSON, deve esistere nella tabella userspace (`"n6"`, `"internet"`, `<iface_dn>`, `"n3"`, `"ran"`, `<iface_ran>`); in caso contrario il comando viene rifiutato senza modificare alcuna mappa. Se omessa, ricade sull'interfaccia egress predefinita della direzione.

* **Default `five_qi` e `gate_status`:** se `five_qi` è omesso nel JSON, viene risolto automaticamente a `2` (`AF41`/`AF43`) quando $\text{MBR} > 0$, e a `9` (`CS0`) quando $\text{MBR} = 0$. I campi `gate_status`, `gate_ul` e `gate_dl` valgono `"open"` per default, garantendo piena retrocompatibilità.

* **Range QFI e 5QI:** `qfi <= 63` (6 bit) e `five_qi` appartenente alla tabella standard supportata.

* **Coerenza `EF` (`1, 3, 65, 82..=85`):** policing stretto obbligatorio ($\text{MBR} > 0$ e $\text{GBR} = \text{MBR}$).

* **Coerenza GBR elastico (`2, 4, 66, 67`):** $\text{GBR} > 0$ se $\text{MBR} > 0$, e sempre $\text{GBR} \le \text{MBR}$.

* **Coerenza Non-GBR (`5, 6, 7, 8, 9, 69`):** $\text{GBR} = 0$ obbligatorio; $\text{MBR} \ge 0$ (con $\text{MBR} > 0$ attiva il policing MBR per SDF in XDP).

* **Burst e identificativi:** `qer_id != 0` e `burst_bytes >= 1500` quando $\text{MBR} > 0$.

**Esempi di invio a caldo tramite `nc`:**

```bash
# Sessione Uplink URLLC con Network Instance simbolica (5QI=82 -> EF 0xB8 -> classe 1:11, strict policing 10/10 Mbps)
echo '{"cmd":"add_uplink","teid":5582,"far_id":21,"far_action":"forward","network_instance":"internet","qos":{"five_qi":82,"qer_id":21,"qfi":10,"gbr_mbps":10,"mbr_mbps":10,"burst_bytes":15000}}' | nc -u -w1 127.0.0.1 8805

# Sessione Uplink Segnalazione IMS con cap MBR opzionale in XDP (5QI=5 -> CS5 0xA0 -> classe 1:12)
echo '{"cmd":"add_uplink","teid":5505,"far_id":22,"far_action":"forward","network_instance":"n6","qos":{"five_qi":5,"qer_id":22,"qfi":11,"gbr_mbps":0,"mbr_mbps":2,"burst_bytes":15000}}' | nc -u -w1 127.0.0.1 8805

# Chiusura live del solo Gate Uplink su QER 22 (DL resta aperto; zero modifiche a PDR/FAR)
echo '{"cmd":"update_qer","five_qi":5,"qer_id":22,"qfi":11,"gbr_ul_mbps":0,"mbr_ul_mbps":2,"gate_ul":"closed","gate_dl":"open"}' | nc -u -w1 127.0.0.1 8805

# Sessione Uplink Video GBR (5QI=4 -> AF31/AF33 -> classi 1:31/1:32, GBR 10 / MBR 20 Mbps)
echo '{"cmd":"add_uplink","teid":5504,"far_id":23,"far_action":"forward","qos":{"five_qi":4,"qer_id":23,"qfi":12,"gbr_mbps":10,"mbr_mbps":20,"burst_bytes":15000}}' | nc -u -w1 127.0.0.1 8805

# Modifica banda live o declassamento a Non-QoS (0/0 -> 5QI=9 -> CS0 0x00 -> classe 1:42)
echo '{"cmd":"update_qer","qer_id":23,"qfi":12,"gbr_ul_mbps":0,"mbr_ul_mbps":0}' | nc -u -w1 127.0.0.1 8805

# Rimozione sessione Uplink
echo '{"cmd":"delete_uplink","teid":5504}' | nc -u -w1 127.0.0.1 8805
```

### Configurazione di test precaricata all'avvio

All'avvio, lo userspace inserisce le seguenti regole di base tramite `apply_command`:

| Direzione | Chiave | Regola |
| ----- | ----- | ----- |
| UL | TEID `9999` | FAR `1` (forward, decap, `network_instance: "n6"`), QER `1` (`five_qi=2`, `qfi=5`, `--gbr-ul` / `--mbr-ul`, burst `15000 B`, `gate: open`) |
| UL | TEID `8888` | FAR `2` (drop, `network_instance: "n6"`), `qos: None` |
| DL | UE `10.60.0.1` | FAR `3` (encap verso gNB `10.0.3.2`, TEID `7001`, sorgente `10.0.3.1`, `network_instance: "n3"`), QER `2` (`five_qi=2`, `qfi=5`, `--gbr-dl` / `--mbr-dl`, burst `15000 B`, `gate: open`) |

Topologia: `ns-gnb` (`10.0.3.2`) $\rightleftarrows$ `veth-gnb`/`veth-n3` $\rightleftarrows$ UPF sull'host $\rightleftarrows$ `veth-n6`/`veth-dn` $\rightleftarrows$ `ns-dn` (`10.0.6.2`).

## 🛠️ Build ed Esecuzione

### 1. Compilazione (Kernel + Userspace)

Assicurati che il `Cargo.toml` del workspace sia configurato (profili `panic = 'abort'` nella root), poi:

```bash
cargo +nightly xtask build-ebpf
cargo build --release
```

### 2. Creazione Namespace (Topologia di Test)

Esegui `scripts/setup_netns.sh` per creare i namespace (`ns-gnb`, `ns-dn`) e le coppie `veth`:

```bash
sudo scripts/setup_netns.sh up
```

### 3. Avvio della UPF Full-Duplex

Una **singola istanza** gestisce contemporaneamente Uplink (`veth-n3` $\rightarrow$ `veth-n6`), Downlink (`veth-n6` $\rightarrow$ `veth-n3`), entrambi gli shaper TC a 4 macro-classi / 8 foglie (`quantum 1514`) e il Control Plane UDP (`127.0.0.1:8805`):

```bash
sudo ./target/release/upf_simply \
  --iface-ran veth-n3 --iface-dn veth-n6 \
  --mbr-ul 20 --gbr-ul 10 \
  --mbr-dl 20 --gbr-dl 10 \
  --non-qos-rate 10 --ef-rate 20 --sig-rate 5 --link-rate 100 \
  --strip-bytes-ul 14 --strip-bytes-dl 58 \
  --cp-addr 127.0.0.1:8805
```

*(Vincoli HTB: sotto `1:1` assicurarsi che $\text{ef-rate} + \text{sig-rate} + 2 \cdot \text{MBR} \le \text{link-rate}$ e $\text{GBR} + 0.01 \cdot \text{MBR} \le \text{MBR}$. Tutte le classi impostano `quantum 1514` esplicitamente, evitando warning `sch_htb` anche con `--link-rate` elevati.)*

### 4. Test Automatici (Data Plane UL/DL e Control Plane Live)

I sender vanno fissati a una CPU con `taskset` poiché lo stato dei TAT risiede in una `PerCpuHashMap`. Con l'istanza Full-Duplex attiva, i test possono essere eseguiti in sequenza o **in parallelo** (assegnando CPU distinte, es. `-c 2` per UL e `-c 3` per DL, e aprendo il sink UDP sulla porta `5000` in `ns-dn` per evitare ICMP Port Unreachable di ritorno) senza riavviare la UPF.

**Uplink** (dentro `ns-gnb`, cattura in `ns-dn`):

```bash
sudo taskset -c 2 ip netns exec ns-gnb python3 scripts/upf_ul_selftest.py \
  --mbr 20 --gbr 10 --non-qos-rate 10 --tc-if veth-n6 \
  --green-class 1:21 --yellow-class 1:22 --non-qos-class 1:42 \
  --burst-bytes 15000 --htb-overhead 0
```

**Downlink** (dentro `ns-dn`, cattura in `ns-gnb`):

```bash
sudo taskset -c 3 ip netns exec ns-dn python3 scripts/upf_dl_selftest.py \
  --mbr 20 --gbr 10 --non-qos-rate 10 --tc-if veth-n3 \
  --green-class 1:21 --yellow-class 1:22 --non-qos-class 1:42 \
  --burst-bytes 15000 --htb-overhead 0
```

> **Nota per test Full-Duplex / esecuzione parallela UL + DL (UDP Sink in `ns-dn`):**
> Quando si eseguono i test Uplink e Downlink contemporaneamente, i pacchetti UDP decapsulati che raggiungono `ns-dn` sulla porta `5000` senza alcun processo in ascolto inducono il kernel a generare risposte `ICMP Port Unreachable` (`576 B`) verso `10.60.0.1`. Poiché tale indirizzo corrisponde alla PDR Downlink attiva su `veth-n6`, questi pacchetti ICMP rientrano nella UPF, consumano token dal bucket Downlink e sporcano i contatori delle classi TC (`1:21`) durante le verifiche di isolamento.
>
> Per evitarlo, avviare in background un sink UDP dentro `ns-dn` usando `sudo -b` (senza accumulo in memoria) prima di lanciare le suite:
>
> ```bash
> sudo -b ip netns exec ns-dn python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('0.0.0.0',5000)); any(not s.recvfrom(2048) for _ in iter(int,1))"
> ```
>
> Verifica con `sudo ip netns exec ns-dn ss -lunp | grep 5000`; al termine dei test terminarlo con `sudo pkill -f "recvfrom"`.

**Control Plane Dinamico Live, Multi-Classe 5QI, Isolamento EF/CS5, Network Instance & Gate Status** (sull'host):

```bash
sudo python3 scripts/test_cp_live.py \
  --mbr-ul 20 --gbr-ul 10 --non-qos-rate 10 --ef-rate 20 --sig-rate 5
```

| Suite / Fase | Verifica |
| ----- | ----- |
| **UL/DL Fase 1 (Funzionale)** | UL: parsing/decap con flag `0x30`/`0x32`/`0x34` e catene di extension header, marcatura `AF41` (`0x88`), TEID in drop e senza PDR. DL: tutti i campi dell'outer header (checksum, lunghezze, TEID, QFI, outer TOS `0x88`), integrità payload interno, limite MTU (`1456 B` vs `1457 B`), UE senza PDR |
| **UL/DL Fase 2 (Sweep di rate)** | Uscita $\approx \min(\text{offerto}, \text{MBR})$; quota verde `AF41` (`0x88`) $\approx \min(\text{offerto}, \text{GBR}) / \min(\text{offerto}, \text{MBR})$, verificata su TOS e contatori HTB (`1:21` / `1:22`) |
| **UL/DL Fase 3 (Dimensione)** | Con carico oltre l'MBR, l'uscita resta $\approx \text{MBR}$ per IP interno da `100`, `500`, `1000` e `1400 B` |
| **UL/DL Fase 4–5 (Burst & Ricarica)** | Dopo quiete passano circa $\text{burst} + \text{MBR} \times t_{\text{invio}}$ byte; dopo pausa il bucket si ricarica |
| **UL/DL Fase 6 (Non-QoS & Anti-Spoofing)** | Sessioni `qos=null` e Non-GBR `0/0`: pacchetti pre-marcati `0x88`/`0x98`/`0xB8` vengono ripuliti a `0x00` (checksum valido) e livellati dallo shaper `1:42` a `--non-qos-rate` |
| **UL/DL Fase 7 (Isolamento Parallelo)** | Flusso QoS (`5QI=2`, `1:21`/`1:22`) e flusso Non-QoS saturato (`1:42`) in esecuzione simultanea senza degrado reciproco |
| **Control Plane Live (Test 1–8)** | Validazione policy (`JSON`, `QFI > 63`, `5QI` invalido, `EF` strict, `Non-GBR` `gbr=0`, `GBR` `gbr>0`, `burst >= 1500`, `network_instance` inesistente UL/DL); ciclo di vita UL/DL; throttling live (`20 -> 2 Mbps`) e declassamento `0/0`; verifica multi-classe live per `5QI=82` (`EF` `0xB8` $\rightarrow$ `1:11`, `0` drop su `pfifo 11:`), `5QI=5` (`CS5` `0xA0` $\rightarrow$ `1:12`, `0` su `1:11`), `5QI=4` (`AF31`/`AF33` $\rightarrow$ `1:31`/`1:32`) e `5QI=6` (`AF11` `0x28` $\rightarrow$ `1:41`) |
| **Control Plane Live (Test 9)** | Isolamento parallelo `EF` (`5QI=82`, `10 Mbps` su `1:11`, `0` drop `pfifo 11:`) contro flood `CS5` (`5QI=5`, `15 Mbps` con anti-spoofing da `0xB8`, confinato a `5 Mbps` su `1:12` con drop solo su `pfifo 12:`) + verifica policing MBR per SDF in XDP su Non-GBR (`5QI=5`, `gbr=0, mbr=2` $\rightarrow$ `2.00 Mbps` esatti e `0` drop su `pfifo 12:`) |
| **Control Plane Live (Test 10)** | Risoluzione `network_instance` simboliche (`"internet"` UL / `"ran"` DL) su sessione bidirezionale condivisa (`QER 30`); chiusura/riapertura live e indipendente di `gate_ul` e `gate_dl` sia su Non-GBR (`5QI=5`, blocco prima del bypass) sia su GBR (`5QI=2`), verificando `CNT_DROP_GATE` separato UL/DL |

**Verifica manuale dell'header incapsulato:**

```bash
sudo ip netns exec ns-gnb tcpdump -i veth-gnb -n -vv -X udp port 2152
```

### Risultati di Validazione

Eseguendo tutte e tre le suite (`upf_ul_selftest.py` 26/26, `upf_dl_selftest.py` 24/24 e `test_cp_live.py` Test 1–10) sulla stessa istanza Full-Duplex (`MBR = 20 Mbps`, `GBR = 10 Mbps`, `non-qos-rate = 10 Mbps`, `ef-rate = 20 Mbps`, `sig-rate = 5 Mbps`, `link-rate = 100 Mbps`, burst `15000 B`, `--strip-bytes-ul 14`, `--strip-bytes-dl 58`) si ottiene **0 FAIL** con bilancio esatto dei contatori:

* **Isolamento `EF` vs `CS5` (Variante A, TEST 9):** Sotto flood `CS5` (`15 Mbps` pre-marcati `0xB8`), il flusso `EF` su `1:11` mantiene esattamente `10.00 Mbps` (`5000/5000` pkt `0xB8`, `dropped 0` su `pfifo 11:`), mentre il flood `CS5` viene riscritto a `0xA0` e livellato a `5.00 Mbps` su `1:12` (`4921` drop confinati esclusivamente in `pfifo 12:`).

* **Policing MBR su Non-GBR (`cir == 0, pir > 0`):** Con `update_qer` su `5QI = 5` (`gbr=0, mbr=2`), XDP policia il flusso esattamente a `2.00 Mbps` (`100%` `CS5 0xA0`, classe `1:12`, `0` drop su `pfifo 12:`).

* **Gate Status UL/DL & Network Instance (TEST 10):** Risoluzione `"internet"`/`"ran"` validata con `20/20` in entrambe le direzioni; la chiusura di `gate_ul` scarta `20/20` in UL lasciando intatto il DL (`20/20`) e viceversa, sia su Non-GBR (`5QI = 5`) sia su GBR (`5QI = 2`), con riapertura immediata senza ricreare le PDR e contabilizzazione esatta su `drop (Gate)` (`40 UL | 40 DL | 80 Totale`).

* **Allineamento XDP** $\leftrightarrow$ **Linux TC HTB (tutte le 8 foglie verificate):** Precisione di `1000,00 B/pkt` grazie a `stab overhead` su `1:11` (`EF`), `1:12` (`CS5`), `1:21`/`1:22` (`AF41`/`AF43`), `1:31`/`1:32` (`AF31`/`AF33`), `1:41` (`AF11`) e `1:42` (`CS0`), senza warning `sch_htb`.

* **Nota sul jitter del burst test su `veth`:** La fase burst da `~4–6 ms` (e l'esecuzione simultanea UL+DL su CPU contese) può occasionalmente risentire del jitter dello scheduler software Python/kernel nella stima della durata d'invio. Le misure su `veth` validano la correttezza algoritmica, non le prestazioni di picco.

## ⚠️ Limiti Noti

* **Stato per-CPU:** I TAT risiedono in una `PerCpuHashMap`: ogni CPU ha il proprio bucket. Se i pacchetti di una stessa QER vengono distribuiti su $N$ CPU, il rate aggregato può raggiungere fino a $N \times \text{MBR}$. Al contrario, dividere i rate per $N$ limita un flusso su singolo core a $\text{MBR} / N$.

* **Classi HTB statiche rispetto a `update_qer`:** Il comando `update_qer` aggiorna istantaneamente i parametri Dual GCRA, il Gate Status e i DSCP nel kernel XDP, ma le classi HTB sulle interfacce di uscita restano ai limiti configurati all'avvio. Ridurre l'MBR sotto il valore iniziale ha effetto immediato, mentre alzarlo oltre il ceil HTB resta limitato dallo shaper.

* **Network Instance senza `bpf_redirect` nel percorso TC:** Nel percorso attuale (`XDP_PASS + Linux TC`), `Far.network_instance` viene validato dal Control Plane e verificato contro loop di forwarding in XDP, mentre l'instradamento effettivo verso l'interfaccia di egress è delegato allo stack IP Linux per preservare lo shaping HTB; l'uso diretto dell'`ifindex` per il redirect avverrà nella modalità `--fast-path`.

* **Due foglie HTB separate per Verde/Giallo (`AFx1` / `AFx3`):** Le coppie `1:21`/`1:22` e `1:31`/`1:32` utilizzano due code foglia `fq_codel` distinte anziché un'unica coda AQM multi-soglia (es. WRED/GRED); sotto saturazione della classe padre ciò può introdurre riordinamento intra-flusso tra pacchetti Verdi e Gialli dello stesso micro-flusso.

* **ECN in Downlink (*Compatibility Mode*):** In Uplink i 2 bit ECN dell'IP interno vengono preservati; in Downlink `encap_dl` inizializza a `0` i bit ECN dell'header esterno (comportamento compatibile con la *Compatibility Mode* di **RFC 6040 / RFC 9601**, non la *Normal Mode*).

* **Checksum IPv4 interno (Uplink):** Il ricalcolo in `mark_dscp_checksum_ipv4hdr` assume header IPv4 standard senza opzioni ($\text{IHL} = 5$, 20 byte).

* **Solo IPv4, MTU 1500, Control Plane semplificato:** Il protocollo UDP/JSON emula le primitive 3GPP N4/PFCP ma non implementa la codifica binaria PFCP completa né il supporto IPv6.

* **Log ed eventi nel percorso caldo:** Le macro `info!` e la scrittura su `RingBuf` per ogni pacchetto GTP-U introducono overhead significativo e vanno rese opzionali (feature Cargo) prima dei benchmark ad alto packet-rate.

* **Overhead HTB fisso:** `--strip-bytes-ul` / `--strip-bytes-dl` sottraggono un valore costante per pacchetto: non coprono frame con tag VLAN o incapsulazioni di lunghezza diversa da quella standard.

## 🛣️ Roadmap e Traguardi

* [x] Parsing base GTP-U in XDP ed eventi verso userspace via `RingBuf`.
* [x] Gestione PDR e FAR tramite mappe eBPF.
* [x] Contatori di esito per-CPU e per-QFI.
* [x] Parsing avanzato GTP-U ed estrazione QFI iterativa.
* [x] **Decapsulazione Uplink:** rimozione dell'header esterno tramite `bpf_xdp_adjust_head` e re-inoltro.
* [x] **Incapsulazione Downlink:** stack IPv4/UDP/GTP con ricalcolo checksum e controllo MTU.
* [x] **Inserimento dinamico del QFI:** Extension Header `0x85` in Downlink (validato su 6 bit).
* [x] **Rate Limiting QoS (trTCM):** Dual GCRA per-CPU con *hard drop* per traffico rosso (MBR), in UL e DL, e supporto al cap MBR opzionale sui flussi Non-GBR (`cir == 0, pir > 0`).
* [x] **Gestione Non-GBR / Non-QoS & Anti-Spoofing DSCP:** bypass dedicato (`CNT_NON_QOS`), marcatura attiva per tutte le classi e preservazione bit ECN in Uplink.
* [x] **Mappatura Multi-Classe 5QI** $\rightarrow$ **DSCP (3GPP TS 23.501 / TS 29.244 + RFC 2474/4594/3246/2597/8100 + GSMA IR.34):** risoluzione nel Control Plane (`EF`, `CS5`, `AF41`/`AF43`, `AF31`/`AF33`, `AF11`, `CS0`) e shaper HTB a 4 macro-classi / **8 foglie (`prio 0..7`, `quantum 1514`)** con `pfifo` dedicata su `1:11` (`EF`) e `1:12` (`CS5`) e `fq_codel` sulle restanti foglie.
* [x] **Allineamento delle unità:** HTB che misura solo l'IP interno (`stab overhead` negativo).
* [x] **Control Plane Dinamico (Mini-PFCP):** listener asincrono Tokio UDP/JSON (`control.rs`) con validazione policy 5QI/QFI e aggiornamento thread-safe delle mappe a runtime (`add`, `update_qer`, `delete`).
* [x] **Gate Status UL/DL (QER) & Network Instance (FAR):** chiusura/riapertura live e indipendente di UL/DL (`CNT_DROP_GATE`, prima del bypass Non-GBR e del Dual-GCRA) e risoluzione alias simbolici DNN/interfaccia (`StdHashMap` $\rightarrow$ `ifindex` + check anti-loop in XDP).
* [x] **UPF Full-Duplex in un'unica istanza:** doppio attach XDP su `N3`/`N6` con dispatch su `IFACE_ROLE_MAP`, doppio shaper TC e contatori/tabelle separati per direzione (`COUNTERS_UL`/`DL`, `QFI_COUNTERS_UL`/`DL`).
* [x] **Suite di test automatici complete a 0 FAIL** (`upf_ul_selftest.py`, `upf_dl_selftest.py`, `test_cp_live.py` Test 1–10 inclusi isolamento `EF` vs `CS5`, cap MBR Non-GBR, Network Instance e Gate Status UL/DL).
* [ ] **Ottimizzazione hot-path per benchmark:** disattivazione condizionale (feature Cargo `telemetry`) di `info!` e `RingBuf` per pacchetto.
* [ ] **Accelerazione `XDP_REDIRECT` (`bpf_fib_lookup`):** modalità `--fast-path` opzionale per bypassare lo stack IP Linux sfruttando `Far.network_instance` e confrontare le prestazioni rispetto al percorso `XDP_PASS + TC`.
* [ ] Benchmark ad alte prestazioni con **TRex** (Mpps, throughput Gbps, latenza su NIC reale / DPDK).
* [ ] Aggiornamento dinamico delle classi HTB (`tc class change`) alla ricezione di `update_qer`.
* [ ] Test multi-flusso e multi-CPU (misura del comportamento aggregato del bucket per-CPU).
* [ ] Corpus di pacchetti malformati (GTP troncato, lunghezze incoerenti, message type diversi da 255, IPv6, opzioni IP).
use anyhow::{Context as _};
use aya::{maps::PerCpuHashMap, programs::{Xdp, XdpMode}};
use aya::util::nr_cpus;
use clap::Parser;
#[rustfmt::skip]
use log::{warn};
use tokio::{net::UdpSocket, signal, sync::mpsc, time::Instant};
use aya::maps::{RingBuf, HashMap, PerCpuArray};
use upf_simply_common::{
    CNT_DECAP, CNT_DROP_FAR, CNT_DROP_GATE, CNT_DROP_QOS, CNT_ENCAP, CNT_ERR, CNT_ERR_INNER_IPV4, CNT_FORWARD, CNT_NO_FAR, CNT_NO_PDR, CNT_NO_QER, CNT_NO_QFI, CNT_NON_QOS, Far, GtpPair, IFACE_ROLE_DN, IFACE_ROLE_RAN, NO_QFI, Pdr, Qer, QerState,
};
use std::{time::Duration};
use std::process::Command;
use std::sync::Arc;
use std::sync::Mutex;
use std::collections::HashMap as StdHashMap;
use std::path::{Path, PathBuf};
mod control;
use crate::control::{ControlCommand, ControlState, apply_command, run_control_plane};

#[derive(Debug, Parser)]
struct Opt {
    #[clap(long, default_value = "veth-n3")]
    iface_ran: String,
    #[clap(long, default_value = "veth-n6")]
    iface_dn: String,
    #[clap(long, default_value = "127.0.0.1:8805")]
    cp_addr: String,
    /// File JSON con array di ControlCommand (profili UE iniziali).
    /// Se omesso, la UPF avvia a mappe vuote in ascolto su cp_addr.
    #[clap(long)]
    config: Option<PathBuf>,
    // --- Budget di interfaccia e classi aggregate DiffServ (Mbps) ---
    #[clap(long, default_value_t = 100)]
    link_rate: u64,
    #[clap(long, default_value_t = 20)]
    ef_rate: u64,
    #[clap(long, default_value_t = 5)]
    sig_rate: u64,
    #[clap(long, default_value_t = 30)]
    af4_rate: u64,
    #[clap(long, default_value_t = 15)]
    af4_gbr: u64,
    #[clap(long, default_value_t = 30)]
    af3_rate: u64,
    #[clap(long, default_value_t = 15)]
    af3_gbr: u64,
    #[clap(long, default_value_t = 10)]
    non_qos_rate: u64,
    #[clap(long, default_value_t = 14)]
    strip_ul: u32,
    #[clap(long, default_value_t = 58)]
    strip_dl: u32,
}

fn get_ifindex(iface: &str) -> anyhow::Result<u32> {
    let path = format!("/sys/class/net/{iface}/ifindex");
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("impossibile leggere {path}: interfaccia '{iface}' inesistente?"))?;
    return raw.trim()
        .parse::<u32>()
        .with_context(|| format!("ifindex non valido per '{iface}': {raw:?}"))
}

struct TcClassRates {
    link_rate: u64,
    ef_rate: u64,
    sig_rate: u64,
    af4_rate: u64,
    af4_gbr: u64,
    af3_rate: u64,
    af3_gbr: u64,
    non_qos_rate: u64,
}

// funzione che invoca i comandi TC
fn setup_tc_shaper(iface: &str, rates: &TcClassRates, strip_bytes: u32) -> anyhow::Result<()> {
    let link_rate_bps = rates.link_rate * 1_000_000;
    let ef_rate_bps = rates.ef_rate * 1_000_000;
    let sig_rate_bps = rates.sig_rate * 1_000_000;
    let rt_sig_bps = (rates.ef_rate + rates.sig_rate) * 1_000_000;
    let af4_rate_bps = rates.af4_rate * 1_000_000;
    let af4_gbr_bps = rates.af4_gbr * 1_000_000;
    let af3_rate_bps = rates.af3_rate * 1_000_000;
    let af3_gbr_bps = rates.af3_gbr * 1_000_000;
    let non_qos_rate_bps = rates.non_qos_rate * 1_000_000;

    println!(
        "Configurazione Traffic Control (HTB Shaper) su {} (Link: {} Mbps, EF: {}, CS5: {}, AF4: {}/{}, AF3: {}/{}, Non-QoS: {} Mbps)...",
        iface,
        rates.link_rate,
        rates.ef_rate,
        rates.sig_rate,
        rates.af4_gbr,
        rates.af4_rate,
        rates.af3_gbr,
        rates.af3_rate,
        rates.non_qos_rate
    );

    // Formattazione per tc (es. "100000000bit")
    let link_rate_str = format!("{}bit", link_rate_bps);
    let ef_rate_str = format!("{}bit", ef_rate_bps);
    let sig_rate_str = format!("{}bit", sig_rate_bps);
    let rt_sig_str = format!("{}bit", rt_sig_bps);
    let af4_rate_str = format!("{}bit", af4_rate_bps);
    let af4_gbr_str = format!("{}bit", af4_gbr_bps);
    let af3_rate_str = format!("{}bit", af3_rate_bps);
    let af3_gbr_str = format!("{}bit", af3_gbr_bps);
    let non_gbr_str = format!("{}bit", non_qos_rate_bps);

    // Rate minima di sussistenza (1% del budget di classe, minimo 1 kbit)
    // per le code Gialle AF43/AF33 e per le foglie Non-QoS.
    let af4_excess_str = format!("{}bit", std::cmp::max(af4_rate_bps / 100, 1000));
    let af3_excess_str = format!("{}bit", std::cmp::max(af3_rate_bps / 100, 1000));
    let non_qos_excess_str = format!("{}bit", std::cmp::max(non_qos_rate_bps / 100, 1000));

    let commands = [
        format!("tc qdisc del dev {} root", iface),
        if strip_bytes > 0 {
            format!(
                "tc qdisc add dev {} root handle 1: stab overhead -{} linklayer ethernet htb default 42",
                iface, strip_bytes
            )
        } else {
            format!("tc qdisc add dev {} root handle 1: htb default 42", iface)
        },

        // QoS Shaper — Classe Padre limitata alla banda fisica del link
        format!(
            "tc class add dev {} parent 1: classid 1:1 htb rate {} ceil {} burst 15000b cburst 15000b quantum 1514",
            iface, link_rate_str, link_rate_str
        ),

        // Classe 1 (Padre) - Real Time / Signaling (1:10)
        format!(
            "tc class add dev {} parent 1:1 classid 1:10 htb rate {} ceil {} burst 15000b cburst 15000b quantum 1514",
            iface, rt_sig_str, rt_sig_str
        ),
        // Coda Real Time (EF) (1:11)
        format!(
            "tc class add dev {} parent 1:10 classid 1:11 htb rate {} ceil {} burst 15000b cburst 15000b prio 0 quantum 1514",
            iface, ef_rate_str, ef_rate_str
        ),
        // Coda Signaling (CS5) (1:12)
        format!(
            "tc class add dev {} parent 1:10 classid 1:12 htb rate {} ceil {} burst 15000b cburst 15000b prio 1 quantum 1514",
            iface, sig_rate_str, sig_rate_str
        ),

        // Classe 2 - Conversational / MC Video (1:20) — Budget aggregato AF4x
        format!(
            "tc class add dev {} parent 1:1 classid 1:20 htb rate {} ceil {} burst 15000b cburst 15000b quantum 1514",
            iface, af4_rate_str, af4_rate_str
        ),
        // Coda Verde AF41 (1:21)
        format!(
            "tc class add dev {} parent 1:20 classid 1:21 htb rate {} ceil {} burst 15000b cburst 15000b prio 2 quantum 1514",
            iface, af4_gbr_str, af4_rate_str
        ),
        // Coda Gialla AF43 (1:22)
        format!(
            "tc class add dev {} parent 1:20 classid 1:22 htb rate {} ceil {} burst 15000b cburst 15000b prio 3 quantum 1514",
            iface, af4_excess_str, af4_rate_str
        ),

        // Classe 3 - Buffered Video / MC Data (1:30) — Budget aggregato AF3x
        format!(
            "tc class add dev {} parent 1:1 classid 1:30 htb rate {} ceil {} burst 15000b cburst 15000b quantum 1514",
            iface, af3_rate_str, af3_rate_str
        ),
        // Coda Verde AF31 (1:31)
        format!(
            "tc class add dev {} parent 1:30 classid 1:31 htb rate {} ceil {} burst 15000b cburst 15000b prio 4 quantum 1514",
            iface, af3_gbr_str, af3_rate_str
        ),
        // Coda Gialla AF33 (1:32)
        format!(
            "tc class add dev {} parent 1:30 classid 1:32 htb rate {} ceil {} burst 15000b cburst 15000b prio 5 quantum 1514",
            iface, af3_excess_str, af3_rate_str
        ),

        // Non-QoS Shaper — Classe 4: Non-GBR / Best Effort (1:40)
        format!(
            "tc class add dev {} parent 1: classid 1:40 htb rate {} ceil {} burst 15000b cburst 15000b quantum 1514",
            iface, non_gbr_str, non_gbr_str
        ),
        // Coda Interactive AF11 (1:41)
        format!(
            "tc class add dev {} parent 1:40 classid 1:41 htb rate {} ceil {} burst 15000b cburst 15000b prio 6 quantum 1514",
            iface, non_qos_excess_str, non_gbr_str
        ),
        // Coda Best Effort CS0 (1:42)
        format!(
            "tc class add dev {} parent 1:40 classid 1:42 htb rate {} ceil {} burst 15000b cburst 15000b prio 7 quantum 1514",
            iface, non_qos_excess_str, non_gbr_str
        ),

        // Qdisc foglia: pfifo su EF/CS5, fq_codel sulle classi elastiche e video
        format!("tc qdisc add dev {} parent 1:11 handle 11: pfifo limit 32", iface),
        format!("tc qdisc add dev {} parent 1:12 handle 12: pfifo limit 64", iface),
        format!("tc qdisc add dev {} parent 1:21 handle 21: fq_codel", iface),
        format!("tc qdisc add dev {} parent 1:22 handle 22: fq_codel", iface),
        format!("tc qdisc add dev {} parent 1:31 handle 31: fq_codel", iface),
        format!("tc qdisc add dev {} parent 1:32 handle 32: fq_codel", iface),
        format!("tc qdisc add dev {} parent 1:41 handle 41: fq_codel", iface),
        format!("tc qdisc add dev {} parent 1:42 handle 42: fq_codel limit 200", iface),

        // Filtri DiffServ (maschera 0xfc per preservare i 2 bit ECN)
        format!("tc filter add dev {} protocol ip parent 1:0 prio 1 u32 match ip tos 0xB8 0xfc flowid 1:11", iface),
        format!("tc filter add dev {} protocol ip parent 1:0 prio 2 u32 match ip tos 0xA0 0xfc flowid 1:12", iface),
        format!("tc filter add dev {} protocol ip parent 1:0 prio 3 u32 match ip tos 0x88 0xfc flowid 1:21", iface),
        format!("tc filter add dev {} protocol ip parent 1:0 prio 4 u32 match ip tos 0x98 0xfc flowid 1:22", iface),
        format!("tc filter add dev {} protocol ip parent 1:0 prio 5 u32 match ip tos 0x68 0xfc flowid 1:31", iface),
        format!("tc filter add dev {} protocol ip parent 1:0 prio 6 u32 match ip tos 0x78 0xfc flowid 1:32", iface),
        format!("tc filter add dev {} protocol ip parent 1:0 prio 7 u32 match ip tos 0x28 0xfc flowid 1:41", iface),
        format!("tc filter add dev {} protocol ip parent 1:0 prio 8 u32 match ip tos 0x00 0xfc flowid 1:42", iface),
    ];

    for cmd_str in commands.iter() {
        let parts: Vec<&str> = cmd_str.split_whitespace().collect();
        let status = Command::new(parts[0]).args(&parts[1..]).status();

        if let Ok(st) = status {
            if !st.success() && !cmd_str.contains("del dev") {
                eprintln!("Attenzione: Comando TC fallito: {}", cmd_str);
            }
        } else if !cmd_str.contains("del dev") {
            eprintln!("Errore nell'esecuzione del comando TC: {}", cmd_str);
        }
    }

    println!("Traffic Control configurato con successo.");
    Ok(())
}

fn load_sessions_from_file(state: &ControlState, path: &Path) -> anyhow::Result<usize> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("impossibile leggere il file sessioni {:?}", path))?;
    let commands: Vec<ControlCommand> = serde_json::from_str(&raw)
        .with_context(|| format!("JSON non valido in {:?}", path))?;

    let count = commands.len();
    for (idx, cmd) in commands.into_iter().enumerate() {
        apply_command(state, cmd)
            .with_context(|| format!("errore nella regola #{} di {:?}", idx + 1, path))?;
    }
    Ok(count)
}


#[tokio::main]
async fn main() -> anyhow::Result<()> {

    let opt = Opt::parse();
    let Opt { iface_ran,
            iface_dn ,
            config,
            cp_addr,
            link_rate,
            ef_rate,
            af4_rate,
            sig_rate,
            af4_gbr,
            af3_rate,
            af3_gbr,
            non_qos_rate,
            strip_ul,
            strip_dl,} = opt;

    anyhow::ensure!(ef_rate > 0 && sig_rate > 0, "ef-rate e sig-rate devono essere > 0");
    anyhow::ensure!(af4_gbr > 0 && af4_gbr <= af4_rate, "af4-gbr deve essere in 1..=af4-rate");
    anyhow::ensure!(af3_gbr > 0 && af3_gbr <= af3_rate, "af3-gbr deve essere in 1..=af3-rate");
    anyhow::ensure!(non_qos_rate > 0, "non-qos-rate deve essere > 0");
    anyhow::ensure!(
        ef_rate + sig_rate + af4_rate + af3_rate <= link_rate,
        "somma dei budget QoS (ef + sig + af4 + af3) supera link-rate"
);

    env_logger::init();
    
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/upf_simply"
    )))?;
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            // SAFETY: The logger owns its file descriptor, which stays open and unchanged
            // while the AsyncFd owns it. We only flush the logger, never replace it.
            let mut logger = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    logger,
                    tokio::io::Interest::READABLE,
                )
            }?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    let (tx, mut rx) = mpsc::channel::<GtpPair>(100);
    let _manager = tokio::spawn(async move {
        while let Some(hdr_gtp)= rx.recv().await {

            let msg = hdr_gtp.msg_type;
            let teid = hdr_gtp.teid;
            let qfi = hdr_gtp.qfi;
            if qfi != NO_QFI {
                //println!("Message Type: {} del TEID: {} con QFI: {}", msg, teid, qfi);
            } else {
                // println!("Message Type: {} del TEID: {}", msg, teid);
            }

        }
    });

    let ifindex_ran = get_ifindex(&iface_ran)?;
    let ifindex_dn = get_ifindex(&iface_dn)?;
    anyhow::ensure!(
        ifindex_ran != ifindex_dn,
        "iface-n3 e iface-n6 devono essere due interfacce diverse"
    );

    let qer_state_map: Arc<Mutex<PerCpuHashMap<_, u32, QerState>>> = Arc::new(Mutex::new(PerCpuHashMap::try_from(ebpf.take_map("QER_STATE_MAP").unwrap())?));
    let qer_map: Arc<Mutex<HashMap<_, u32, Qer>>> = Arc::new(Mutex::new(HashMap::try_from(ebpf.take_map("QER_MAP").unwrap())?));
    let far_map: Arc<Mutex<HashMap<_, u32, Far>>> = Arc::new(Mutex::new(HashMap::try_from(ebpf.take_map("FAR_MAP").unwrap())?));
    let ul_pdr_map: Arc<Mutex<HashMap<_, u32, Pdr>>> = Arc::new(Mutex::new(HashMap::try_from(ebpf.take_map("UL_PDR_MAP").unwrap())?));
    let dl_pdr_map: Arc<Mutex<HashMap<_, u32, Pdr>>> = Arc::new(Mutex::new(HashMap::try_from(ebpf.take_map("DL_PDR_MAP").unwrap())?));

    let mut ni_map = StdHashMap::new();
    // Alias simbolici 3GPP/DNN mappati sugli ifindex reali
    ni_map.insert(iface_dn.clone(), ifindex_dn);
    ni_map.insert("n6".to_string(), ifindex_dn);
    ni_map.insert("internet".to_string(), ifindex_dn);
    ni_map.insert(iface_ran.clone(), ifindex_ran);
    ni_map.insert("n3".to_string(), ifindex_ran);
    ni_map.insert("ran".to_string(), ifindex_ran);
    
    let num_cpus = nr_cpus().expect("Impossibile determinare il numero di CPU") as u64; // Calcola quante code hardware/CPU stanno elaborando il traffico
    let cpu_div = 1;
    let list_maps = ControlState {
        ul_pdr_map,
        dl_pdr_map,
        far_map,
        qer_map,
        qer_state_map,
        network_instances: Arc::new(ni_map),
        default_ul_ni: ifindex_dn,
        default_dl_ni: ifindex_ran,
        num_cpus,
        cpu_div,

    };
    // CARICAMENTO REGOLE PDR, FAR, QER
    if let Some(config_path) = &config {
        let loaded = load_sessions_from_file(&list_maps, config_path)?;
        println!("Caricate {} regole utente da {:?}", loaded, config_path);
    } else {
        println!("Avvio senza file --config: mappe vuote, in attesa di comandi su {}", cp_addr);
    }

    let socket = UdpSocket::bind(cp_addr).await?;
    let list_map_cp = list_maps.clone();
    let _control_plane = tokio::spawn(async move {
        run_control_plane(socket, list_map_cp).await
    });

    
    let mut iface_role_map: HashMap<_, u32, u8> = HashMap::try_from(
        ebpf.map_mut("IFACE_ROLE_MAP")
            .context("mappa IFACE_ROLE_MAP non trovata")?,
    )?;
    iface_role_map.insert(ifindex_ran, IFACE_ROLE_RAN, 0)?;
    iface_role_map.insert(ifindex_dn, IFACE_ROLE_DN, 0)?;

    println!(
        "Ruoli interfacce: {} (ifindex {}) -> RAN | {} (ifindex {}) -> DATA NETWORK",
        iface_ran, ifindex_ran, iface_dn, ifindex_dn
    );

    let program: &mut Xdp = ebpf.program_mut("upf_simply").unwrap().try_into()?;
    program.load()?;
    program.attach(&iface_ran, XdpMode::default())
        .context("failed to attach the XDP program with default mode - try changing XdpMode::default() to XdpMode::Skb")?;
    program.attach(&iface_dn, XdpMode::default())
        .context("failed to attach the XDP program with default mode - try changing XdpMode::default() to XdpMode::Skb")?;

    // lo shaper va messo sull'interfaccia di USCITA del tunnel
    let tc_rates = TcClassRates {
            link_rate,
            ef_rate,
            sig_rate,
            af4_rate,
            af4_gbr,
            af3_rate,
            af3_gbr,
            non_qos_rate,
    };
    setup_tc_shaper(&iface_dn, &tc_rates, strip_ul)?;
    setup_tc_shaper(&iface_ran, &tc_rates, strip_dl)?;

    println!("In ascolto dei pacchetti..... Premi Ctrl +C per uscire");

    let mut ring_buf = RingBuf::try_from(ebpf.take_map("IP_EVENTS").unwrap()).expect("Errore nella ricerca della mappa"); 
    let counters_dl: PerCpuArray<aya::maps::MapData, u64> = PerCpuArray::try_from(ebpf.take_map("COUNTERS_DL").unwrap())?;
    let counters_ul: PerCpuArray<aya::maps::MapData, u64> = PerCpuArray::try_from(ebpf.take_map("COUNTERS_UL").unwrap())?;
    let qfi_counters_dl: PerCpuArray<aya::maps::MapData, u64> = PerCpuArray::try_from(ebpf.take_map("QFI_COUNTERS_DL").unwrap())?;
    let qfi_counters_ul: PerCpuArray<aya::maps::MapData, u64> = PerCpuArray::try_from(ebpf.take_map("QFI_COUNTERS_UL").unwrap())?;
    let mut last_print = Instant::now();
    let mut last_print_tc = Instant::now();
    loop {
        while let Some(item) = ring_buf.next() {
            // println!("Size ricevuta: {}", item.len());
            if item.len() == std::mem::size_of::<GtpPair>() {
                let event  = unsafe { std::ptr::read_unaligned(item.as_ptr() as *const GtpPair) };

                let _ = tx.send(event).await.unwrap();
            }
        }
        
        tokio::select! {
            _ = signal::ctrl_c() => {
                println!("");
                println!("Exiting...");
                break;
            }
            _ = tokio::time::sleep(Duration::from_millis(500)) => {
                if last_print.elapsed() >= Duration::from_secs(5) {
                    println!("\n---XDP POLICING REPORT----");
                    let _ = print_qfi(&qfi_counters_ul, &qfi_counters_dl);
                    let _ = print_counters(&counters_ul, &counters_dl);
                    last_print = tokio::time::Instant::now();
                    
                    if last_print_tc.elapsed() >= Duration::from_secs(30) {
                    println!("\n--- TC UPLINK SHAPING REPORT ---");
                    let _ = print_tc_stats(&iface_dn);
                    println!("\n--- TC DOWNLINK SHAPING REPORT ---");
                    let _ = print_tc_stats(&iface_ran); 
                    last_print_tc = tokio::time::Instant::now();
                    }
                    println!("-----------");
                }  
                  
            }
        }
    }
    println!("\n---FINAL REPORT----");
    println!("\n---XDP POLICING REPORT----");
    let _ = print_qfi(&qfi_counters_ul, &qfi_counters_dl);
    let _ = print_counters(&counters_ul, &counters_dl);
    println!("\n--- TC UPLINK SHAPING REPORT ---");
    let _ = print_tc_stats(&iface_dn);
    println!("\n--- TC DOWNLINK SHAPING REPORT ---");
    let _ = print_tc_stats(&iface_ran);
    println!("-----------");
    Ok(())
}

fn sum_per_cpu(map: &PerCpuArray<aya::maps::MapData, u64>, idx: u32) -> anyhow::Result<u64> {
    let per_cpu = map.get(&idx, 0)?;
    Ok(per_cpu.iter().sum())
}

fn print_counters(
    ul: &PerCpuArray<aya::maps::MapData, u64>,
    dl: &PerCpuArray<aya::maps::MapData, u64>,
) -> anyhow::Result<()> {
    let voci = [
        (CNT_FORWARD, "forward"),
        (CNT_DECAP, "pkts decapsulati"),
        (CNT_ENCAP, "pkts incapsulati"),
        (CNT_NON_QOS, "pkts Non-QoS"),
        (CNT_DROP_FAR, "drop (FAR)"),
        (CNT_DROP_QOS, "drop (QoS)"),
        (CNT_DROP_GATE, "drop (Gate)"),
        (CNT_NO_PDR, "nessun PDR"),
        (CNT_NO_FAR, "nessun FAR"),
        (CNT_NO_QER, "nessuna QER"),
        (CNT_NO_QFI, "nessuna QFI"),
        (CNT_ERR_INNER_IPV4, "inner pkt not ipv4"),
        (CNT_ERR, "general pkt errors"),
    ];

    let sep = "-".repeat(59);
    println!("{sep}");
    println!(
        "{:<20} | {:>10} | {:>10} | {:>10}",
        "Contatore", "Uplink", "Downlink", "Totale"
    );
    println!("{sep}");

    for (idx, nome) in voci {
        let val_ul = sum_per_cpu(ul, idx)?;
        let val_dl = sum_per_cpu(dl, idx)?;
        let tot = val_ul + val_dl;
        println!("{nome:<20} | {val_ul:>10} | {val_dl:>10} | {tot:>10}");
    }

    println!("{sep}");
    Ok(())
}

fn print_qfi(
    qfi_ul: &PerCpuArray<aya::maps::MapData, u64>,
    qfi_dl: &PerCpuArray<aya::maps::MapData, u64>,
) -> anyhow::Result<()> {
    let sep = "-".repeat(59);
    let mut printed_header = false;

    for idx in 0..64 {
        let val_ul = sum_per_cpu(qfi_ul, idx)?;
        let val_dl = sum_per_cpu(qfi_dl, idx)?;
        if val_ul == 0 && val_dl == 0 {
            continue;
        }

        if !printed_header {
            println!("{sep}");
            println!(
                "{:<20} | {:>10} | {:>10} | {:>10}",
                "QFI", "Uplink", "Downlink", "Totale"
            );
            println!("{sep}");
            printed_header = true;
        }

        let tot = val_ul + val_dl;
        println!("{idx:<20} | {val_ul:>10} | {val_dl:>10} | {tot:>10}");
    }

    if printed_header {
        println!("{sep}");
    } else {
        println!("(nessun traffico QFI)");
    }
    Ok(())
}

fn print_tc_stats(iface: &str) {
    if let Ok(output) = std::process::Command::new("tc")
        .args(["-s", "class", "show", "dev", iface])
        .output()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Filtriamo le righe vuote per mantenere il terminale pulito
        for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
            println!("{}", line);
        }
    } else {
        println!("Impossibile recuperare le statistiche TC per {}", iface);
    }
}
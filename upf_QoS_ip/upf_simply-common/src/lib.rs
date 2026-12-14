#![no_std]


pub const IFACE_ROLE_RAN: u8 = 1;
pub const IFACE_ROLE_DN: u8 = 2;

#[repr(C)] // impone al compilatore Rust di allineare la memoria come farebbe un compilatore C
#[derive(Clone, Copy, Debug)]
pub struct GtpPair {
    pub msg_type: u8,
    pub qfi: u8,
    pub _pad: [u8; 2],
    pub teid: u32,
    
}

pub const NO_QFI: u8 = 0xFF; // valore per mappare QFI non presente
pub const N_CONT: u32 = 64;

#[repr(C)] 
#[derive(Clone, Copy, Debug)]
pub struct Pdr {
    pub far_id: u32,
    pub qer_id: u32,
    pub outer_hdr_removed: u8, // // sorta di flag per rimozione hdr esterno
    pub _pad: [u8; 3],
}

pub const GATE_OPEN: u8 = 0;
pub const GATE_CLOSED: u8 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Far {
    pub action: u8,
    pub outer_hdr_creation: u8, // sorta di flag per creazione hdr esterno
    pub _pad: [u8; 2],
    // campi per l'incapsulamento
    pub peer_ip: u32,
    pub peer_teid: u32,
    pub local_ip: u32,
    pub network_instance: u32,

}

pub const FAR_DROP: u8 = 0;
pub const FAR_FORWARD: u8 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Qer {
    pub qfi: u8,
    pub five_qi: u8,
    pub dscp_green: u8,
    pub dscp_yellow: u8,
    pub gate_ul: u8,
    pub gate_dl: u8,
    pub _pad: [u8; 2],
    pub cir_ul: BucketParam,
    pub pir_ul: BucketParam,
    pub cir_dl: BucketParam,
    pub pir_dl: BucketParam,
    // pub mbr_ul_scaled: u64,      // Maximum Bit Rate scalato (in byte) per l'Uplink (pre-calcolato dall'userspace)
    // pub mbr_dl_scaled: u64,      // MBR scalato per il Downlink
    // pub burst_ul: u64,    // Burst Size in byte per l'Uplink
    // pub burst_dl: u64,    // Burst Size in byte per il Downlink 
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BucketParam {
    pub ns_per_byte: u64,
    pub burst_tolerance_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QerState {
    pub tat_cir_ul: u64,    //Theoretical Arrival Time associato al Commited Information Rate
    pub tat_pir_ul: u64,    //Theoretical Arrival Time associato al Peak Information Rate
    pub tat_cir_dl: u64,    
    pub tat_pir_dl: u64,

    // pub last_update_ul: u64, // Timestamp in nanosecondi
    // pub last_update_dl: u64,
    // pub tokens_ul: u64,   // Token disponibili per l'Uplink (in Byte)
    // pub tokens_dl: u64,   // Token disponibili per il Downlink (in Byte)
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for QerState {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Pdr {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Far {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Qer {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for BucketParam {}

pub const DSCP_BE: u8 = 0;
pub const DSCP_AF11: u8 = 10;
pub const DSCP_AF13: u8 = 14;
pub const DSCP_EF: u8 = 46;
pub const DSCP_CS5: u8 = 40;
pub const DSCP_AF41: u8 = 34;
pub const DSCP_AF43: u8 = 38;
pub const DSCP_AF31: u8 = 26;
pub const DSCP_AF33: u8 = 30;


pub const CNT_FORWARD: u32 = 0;
pub const CNT_DROP_FAR: u32 = 1;
pub const CNT_NO_PDR: u32 = 2;
pub const CNT_NO_FAR: u32 = 3;
pub const CNT_NO_QFI: u32 = 4;
pub const CNT_DECAP: u32 = 5;
pub const CNT_ENCAP: u32 = 6;
pub const CNT_ERR_INNER_IPV4: u32 = 7;
pub const CNT_ERR: u32 = 8; // racchiude tutti gli errori generici sui pkts
pub const CNT_DROP_QOS: u32 = 9;
pub const CNT_NO_QER: u32 = 10;
pub const CNT_NON_QOS: u32 = 11;
pub const CNT_DROP_GATE: u32 = 12;
pub const CNT_MAX: u32 = 13;


use core::mem;
use aya_ebpf::programs::XdpContext;
use aya_log_ebpf::info;
use network_types::ip::{IpProto, Ipv4Hdr};
use upf_simply_common::CNT_ERR;


pub enum EsitoPolicing {
    NonQos(u8),
    Green(u8),
    Yellow(u8),
    Red,
    GateClosed,
}

#[derive(Clone, Copy)]
pub struct Ipv4Info {
    pub ihl_bytes: usize,
    pub next_proto: IpProto,
    pub ip_dst: u32,
    pub total_length: u16,
    
}

#[inline(always)]
pub fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, u32> {
    let start = ctx.data();
    let end = ctx.data_end();
    if start + offset + mem::size_of::<T>() > end {
        return Err(CNT_ERR);
    }
    Ok((start + offset) as *const T)
}

#[inline(always)]
pub fn ptr_at_mut<T>(ctx: &XdpContext, offset: usize) -> Result<*mut T, u32> {
    let start = ctx.data();
    let end = ctx.data_end();
    if start + offset + mem::size_of::<T>() > end {
        return Err(CNT_ERR);
    }
    Ok((start + offset) as *mut T)
}

#[inline(always)]
pub fn parse_ipv4(ctx: &XdpContext, offset: usize) -> Result<Ipv4Info, u32> {
    let ipv4hdr: *const Ipv4Hdr = ptr_at(ctx, offset).map_err(|_| {
        info!(ctx, "ip: fuori bounds");
        CNT_ERR
    })?;
    let ihl = unsafe { (*ipv4hdr).ihl() } as usize;
    if ihl < Ipv4Hdr::LEN {
        info!(ctx, "ip hdr troppo piccolo");
        return Err(CNT_ERR);
    }
    
    let next_proto = match unsafe { (*ipv4hdr).proto() } {
        Ok(proto) => proto,
        Err(_) => return Err(CNT_ERR),
    };
    let dst = u32::from_be_bytes(unsafe { (*ipv4hdr).dst_addr });
    let length_pkt = unsafe {(*ipv4hdr).tot_len() }; //già in Network Order
    
    Ok(Ipv4Info {
        ihl_bytes: ihl,
        next_proto,
        ip_dst: dst,
        total_length: length_pkt
    })
}
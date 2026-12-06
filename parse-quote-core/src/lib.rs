use core::{convert::Into, result::Result::Err};
use std::{collections::HashMap, fs::File, io::Read, path::Path};
use thiserror::Error;
use flate2::read::GzDecoder;
use pcap_file::pcap::{PcapReader,PcapReadError};

//Constants
const GZIP:&str="gz";
const ETH_HEADER_LEN:usize=14;
const ETH_TYPE_IPV4:u16=0x0800;
const ETH_TYPE_IPV6:u16=0x86DD;
const ETH_TYPE_VLAN:u16=0x8100;
const ETH_TYPE_QINQ:u16=0x88A8;
const ETH_TYPE_VLAN_ALT:u16=0x9100;
const ETH_TYPE_ARP:u16=0x0806;
const IEEE_802_3:u16=0x0027;
//Errors
#[derive(Debug,Error)]
pub enum ParseErrors{
    #[error("file I/O error:{0}")]
    Io(#[from] std::io::Error),//For file access and reading failures


    #[error("invalid PCAP file:{0}")]
    Pcap(#[from] PcapReadError),//For corrupted pcap headers 


    #[error("unsupported network protocol:{0}")]
    UnsupportedProtocol(String),//For wrong network protocols
    

    #[error("invalid ethernet type:{0}")]
    InvalidEthernet(String),//For invalid Ethernet type

    #[error("invalid quote message: {0}")]
    InvalidQuote(String),//For misaligned quote messages
}


//structures
//Statistics
#[derive(Debug)]
pub struct CaptureStatistics{
    pub packets_read:u64,
    pub datalink: String,
    pub protocols:ProtocolStatistics,
}
//Ethernet frame header 
#[derive(Debug,Clone,Copy)]
pub struct EthernetFrame<'a>{
    pub destination:[u8;6],
    pub source:[u8;6],
    pub ethernet_type:u16,
    pub payload:&'a [u8],//'a for directly borrowing from the original packet

}
//Protocol Statistics 
#[derive(Debug,Default)]
pub struct ProtocolStatistics{
    pub ipv4:u64,
    pub ipv6:u64,
    pub arp:u64,
    pub ieee_802_3:u64,
    pub other:HashMap<u16,u64>,
}


//Capturing the pcap file messages
//Decompressing
fn open_capture(path:&Path)->Result<Box<dyn Read>,ParseErrors>{
    let file=File::open(path)?;
    let is_gzip=path.extension()
        .and_then(|ext|ext.to_str())
        .is_some_and(|ext|ext.eq_ignore_ascii_case(GZIP));
    if is_gzip{
        Ok(Box::new(GzDecoder::new(file)))
    }else {
        Ok(Box::new(file))
    }
}
//reading pcap file 
fn read_capture(reader:Box<dyn Read>)->Result<CaptureStatistics,ParseErrors>{
    let mut pcap=PcapReader::new(reader)?;
    let datalink=format!("{:?}",pcap.header().datalink);
    let mut packets_read=0_u64;
    let mut protocols=ProtocolStatistics::default();
    while let Some(packet)=pcap.next_packet(){
        let packet=packet?;
        packets_read+=1;
        match extract_ethernet(&packet.data()){
            Ok(frame)=>{
                match frame.ethernet_type{
                    ETH_TYPE_IPV4=>{
                        protocols.ipv4+=1;
                    }
                    ETH_TYPE_IPV6=>{
                        protocols.ipv6+=1;
                    }
                    ETH_TYPE_ARP=>{
                        protocols.arp+=1;
                    }
                    IEEE_802_3=>{
                        protocols.ieee_802_3+=1;
                    }
                    _=>{
                        *protocols.other.entry(frame.ethernet_type).or_insert(0)+=1;
                    }
                }
            }
            Err(error)=>{
                eprintln!("Skipping malformed frame:{error}");
            }
        }
    }
    Ok(CaptureStatistics{
        packets_read,
        datalink,
        protocols,})
}
//To extract the ethernet type 
fn extract_ethernet(packet:&[u8])->Result<EthernetFrame<'_>,ParseErrors>{
    if packet.len()< ETH_HEADER_LEN{
        return Err(ParseErrors::InvalidEthernet("
        Ethernet frame is shorter than 14 bytes
                ".into(),));

    }
    let mut destination=[0u8;6];
    let mut source=[0u8;6];
    destination.copy_from_slice(&packet[0..6]);
    source.copy_from_slice(&packet[6..12]);
    let mut ethernet_type=u16::from_be_bytes([packet[12],packet[13]]);
    let mut offset=ETH_HEADER_LEN;
    while matches!(ethernet_type,ETH_TYPE_VLAN|ETH_TYPE_VLAN_ALT | ETH_TYPE_QINQ) {
        if packet.len()<offset+4{
            return Err(ParseErrors::InvalidEthernet("Truncated VLAN Header".into(),));
        }
        ethernet_type=u16::from_be_bytes([packet[offset+2],packet[offset+3]]);
        offset+=4;
        
        
    }

    Ok(EthernetFrame{
        destination,
        source,
        ethernet_type,
        payload:&packet[offset..],

    })
}


//processing a pcap capture and extract its quoate message
// # Arguments
// `path`- Path to the input pcap.gz file 
// `reorder`- whether to reorder quotes by acceptance timestamps
pub fn process_file( 
    path:&Path,
    _reorder:bool,
    )-> Result<CaptureStatistics,ParseErrors>{
    let reader=open_capture(path)?;
    read_capture(reader)
    
}

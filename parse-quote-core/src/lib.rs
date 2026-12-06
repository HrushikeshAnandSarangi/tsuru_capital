use core::{convert::{Into, TryInto}, result::Result::{Err}, usize};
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

    #[error("invalid IPV4 packet:{0}")]
    InvalidIpv4(String),//For damaged ipv4 packets 

    #[error("invalid UDP datagram:{0}")]
    InvalidUdp(String),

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
    pub udp:UdpStatistics,
}
//UDP Statistics 
#[derive(Debug,Default)]
pub struct UdpStatistics{
    pub udp:u64,
    pub target_udp:u64,
    pub quote_candidates:u64,
    pub valid_quotes:u64,
    pub invalid_quotes:u64,
}
//IPV4 Packets skeleton
pub struct Ipv4Packet<'a>{
    pub source:[u8;4],
    pub destination:[u8;4],
    pub protocol:u8,
    pub total_length:u16,
    pub fragment_offset:u16,
    pub more_fragments:bool,
    pub payload: &'a [u8],
}
//UDP datagram  structure 
#[derive(Debug)]
pub struct UdpDatagram<'a>{
    pub source_port:u16,
    pub destination_port:u16,
    pub length:u16,
    pub checksum:u16,
    pub payload: &'a [u8],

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
                        match extract_ipv4(frame.payload){
                            Ok(ip)=>{
                                if ip.protocol != 17{
                                    continue;
                                }
                                if ip.protocol == 17{
                                    protocols.udp.udp+=1;
                                }
                                if ip.fragment_offset !=0 || ip.more_fragments{
                                    continue;
                                }
                                match extract_udp(ip.payload){
                                    Ok(udp)=>{
                                        if udp.destination_port != 15515 && udp.destination_port != 15516{
                                            continue;
                                        }
                                        protocols.udp.target_udp+=1;
                                        if udp.payload.starts_with(b"B6034"){
                                            protocols.udp.quote_candidates+=1;
                                            if udp.payload.len()==215 && udp.payload[214]==0xFF{
                                                protocols.udp.valid_quotes+=1;
                                            }else{
                                                protocols.udp.invalid_quotes+=1;
                                            }
                                            println!("Quote Candidate | Src:{} | Destination:{} | Payload Length: {}",udp.source_port,udp.destination_port,udp.payload.len());
                                        }


                                    }
                                    Err(error)=>{
                                        eprintln!("Invalid UDP Packet:{error}");

                                    }

                                }
                            }
                            Err(error)=>{
                                eprintln!("invalid IPv4 packet: {error}");
                            }
                        }

                        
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
        protocols,

    })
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


//Ipv4 Parser 
fn extract_ipv4(packet:&[u8])->Result<Ipv4Packet<'_>,ParseErrors>{
    if packet.len()<20{
        return Err(ParseErrors::InvalidIpv4("Packet shorter than minimum IPV4 header".into()));

    }
    let version=packet[0]>>4;
    let ihl=packet[0] & 0x0F;
    if version != 4{
        return Err(ParseErrors::InvalidIpv4("Invalid IPv4 version".into()));
    }
    if ihl<5 {
        return Err(ParseErrors::InvalidIpv4("Invalid IPv4 header length".into()));
    }
    let header_length=(ihl as usize) * 4;
    if packet.len() < header_length{
        return Err(ParseErrors::InvalidIpv4("Truncated Ipv4 header".into()));
    }

    let total_length=u16::from_be_bytes([packet[2],packet[3]]);
    let total_length= total_length as usize;
    if total_length< header_length{
        return Err(ParseErrors::InvalidIpv4("Total length smaller than header length".into()));
    }
    if packet.len()<total_length{
        return Err(ParseErrors::InvalidIpv4("Truncated IPV4 Packet".into()));
    }
    let flags_offset=u16::from_be_bytes([packet[6],packet[7]]);
    let more_fragments=(flags_offset & 0x2000)!=0;
    let fragment_offset=flags_offset & 0x1FFF;

    let source=packet[12..16].try_into().unwrap();
    let destination=packet[16..20].try_into().unwrap();
    let protocol=packet[9];
    let payload=&packet[header_length..total_length];
    Ok(
        Ipv4Packet{
            source,
            destination,
            protocol,
            total_length: total_length as u16,
            fragment_offset,
            more_fragments,
            payload,
    }
    )


}


//UDP Parser 
fn extract_udp(payload:&[u8])-> Result<UdpDatagram<'_>,ParseErrors>{
    if payload.len()<8{
        return Err(ParseErrors::InvalidUdp("Payload shorten than the UDP header".into()));

    }

    let source_port=u16::from_be_bytes([payload[0],payload[1]]);
    let destination_port=u16::from_be_bytes([payload[2],payload[3]]);
    let length=u16::from_be_bytes([payload[4],payload[5]]) as usize;
    let checksum=u16::from_be_bytes([payload[6],payload[7]]);
    if length<8{
        return Err(ParseErrors::InvalidUdp("UDP length Smaller than the header size".into()));
    }
    if length>payload.len(){
        return Err(ParseErrors::InvalidUdp("UDP length exceeds available payload".into()));
    }
    let udp_payload=&payload[8..length];
    Ok(
        UdpDatagram{
            source_port,
            destination_port,
            length:length as u16,
            checksum,
            payload:udp_payload,
    }
    )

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

use std::{fs::File, path::Path, io::Read};
use thiserror::Error;
use flate2::read::GzDecoder;
use pcap_file::pcap::{PcapReader,PcapReadError};

//Constants
const GZIP:&str="gz";
//Errors
#[derive(Debug,Error)]
pub enum ParseErrors{
    #[error("file I/O error:{0}")]
    Io(#[from] std::io::Error),//For file access and reading failures


    #[error("invalid PCAP file:{0}")]
    Pcap(#[from] PcapReadError),//For corrupted pcap headers 


    #[error("unsupported network protocol:{0}")]
    UnsupportedProtocol(String),//For wrong network protocols

    #[error("invalid quote message: {0}")]
    InvalidQuote(String),//For misaligned quote messages
}
//structures
#[derive(Debug)]
pub struct CaptureStatistics{
    pub packets_read:u64,
    pub datalink: String,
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
    while let Some(packet)=pcap.next_packet(){
        let packet=packet?;
        packets_read+=1;
        let _=packet;
    }
    Ok(CaptureStatistics{
        packets_read,
        datalink,})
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

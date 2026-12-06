//This is executable binary

///Dependencies
use clap::Parser;
use std::path::PathBuf;

///Decompress and parse the pcap file.
#[derive(Parser,Debug)]
#[command(name="parse-data",
    version,
    about="Parse quote data from the pcap file")]
struct Args{
    //Path to the input .pcap.gz file! 
    #[arg(value_name="FILE")]
    input:PathBuf,

    //Sort quote by exchange timestamps
    #[arg(short,long)]
    reorder:bool,
}




fn main() {
    let args=Args::parse();
    match parse_quote_core::process_file(&args.input,args.reorder){
        Ok(stats)=>{
            println!("Packets read:{}",stats.packets_read);
            println!("Data link:{}",stats.datalink);
            println!("Protocols count:{:?}",stats.protocols);
        }
        Err(error)=>{
            eprint!("Error:{error}");
            std::process::exit(1);
        }
    }
}

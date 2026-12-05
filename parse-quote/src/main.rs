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
    println!("Input file:{}",args.input.display());
    println!("Reordering enabled: {}",args.reorder);
}

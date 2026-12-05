use std::path::Path;

//Errors
#[derive(Debug)]
pub enum ParseErrors{
    NotImplemented,
}

//processing a pcap capture and extract its quoate message
// # Arguments
// `path`- Path to the input pcap.gz file 
// `reorder`- whether to reorder quotes by acceptance timestamps
pub fn process_file( 
    path:&Path,
    reorder:bool,
    )-> Result<(),ParseErrors>{
    todo!("Implementation pending")
}

//! Take an index of schema 12 back to 11, for a release that reads that: stop the writer,
//! run this on the index, then put the older release back.
//!
//! `cargo run --release -p ttx-index --example index-12-to-11 -- <index.sqlite>`

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: index-12-to-11 <index.sqlite>")?;
    let write = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE;
    let mut conn = rusqlite::Connection::open_with_flags(path, write)?;
    ttx_index::down_to_11(&mut conn)?;
    println!("schema 11");
    Ok(())
}

#![forbid(unsafe_code)]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let handle = std::thread::Builder::new()
        .name("ferrux-dst".into())
        .stack_size(ferrux_sim::DST_THREAD_STACK_BYTES)
        .spawn(ferrux_sim::run_default_dst)?;
    match handle.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(msg)) => Err(msg.into()),
        Err(_) => Err("DST worker thread panicked".into()),
    }
}

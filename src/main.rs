#![forbid(unsafe_code)]
mod cli;
mod format;

fn main() -> std::process::ExitCode {
    match cli::run(std::env::args_os().skip(1)) {
        Ok(status) => status.into(),
        Err(e) => {
            eprintln!("reproof: {}", format::safe(&e));
            2.into()
        }
    }
}

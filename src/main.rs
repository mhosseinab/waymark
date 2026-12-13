fn main() -> std::process::ExitCode {
    match waymark::main_entry(std::env::args_os().skip(1)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Waymark: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

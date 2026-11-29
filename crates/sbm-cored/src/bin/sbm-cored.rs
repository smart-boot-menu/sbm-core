use std::process::ExitCode;

use sbm_cored::{EXIT_STAGED_RELOAD, ServeExit};

fn main() -> ExitCode {
    match sbm_cored::serve() {
        Ok(ServeExit::Stopped) => ExitCode::SUCCESS,
        // Orderly staged self-reload: the supervisor re-verifies and swaps the binary.
        Ok(ServeExit::Reload) => ExitCode::from(EXIT_STAGED_RELOAD),
        Err(err) => {
            eprintln!("sbm-cored: {err}");
            ExitCode::FAILURE
        }
    }
}

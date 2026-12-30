use std::process::ExitCode;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let code = git_agent_guard::cli::run(&argv);
    ExitCode::from(code as u8)
}

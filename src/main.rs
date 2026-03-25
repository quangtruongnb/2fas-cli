mod cli;
mod core;
mod crypto;
mod import;
mod tui;

use clap::Parser;
use cli::{Cli, Commands};

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Some(Commands::Add(args)) => cli::add::execute(args),
        Some(Commands::Code(args)) => cli::code::execute(args),
        Some(Commands::List) => cli::list::execute(),
        Some(Commands::Rm(args)) => cli::rm::execute(args),
        Some(Commands::Lock) => cli::lock::execute(),
        Some(Commands::Passwd) => cli::passwd::execute(),
        Some(Commands::Import(args)) => cli::import::execute(args),
        Some(Commands::Export(args)) => cli::export::execute(args),
        None => {
            // No subcommand — launch the TUI
            tui::run()
        }
    };

    if let Err(e) = result {
        eprintln!("❌ Error: {:#}", e);
        std::process::exit(1);
    }
}

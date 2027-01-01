#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if let Some(result) = timelimit_desktop::background_command() {
        if let Err(message) = result {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(feature = "tray")]
    timelimit_desktop::run();
}

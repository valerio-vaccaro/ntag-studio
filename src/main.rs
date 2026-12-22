// Without this, Windows opens a console next to the window.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod classic;
mod crypto;
mod desfire;
mod dna;
mod libnfc;
mod log;
mod ndef;
mod ntag;
mod originality;
mod sim;
mod tag;
mod theme;
mod transport;
mod worker;

use eframe::egui::ViewportBuilder;

/// On Ctrl+C, `kill` or the end of the desktop session, closes the reader before
/// ending. A second signal ends the program at once.
#[cfg(unix)]
fn handle_signals(closer: worker::Closer) -> std::io::Result<()> {
    use signal_hook::{consts::*, iterator::Signals, low_level::emulate_default_handler};
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP, SIGQUIT])?;
    std::thread::spawn(move || {
        let mut closing = false;
        for signal in signals.forever() {
            let end = move || {
                let _ = emulate_default_handler(signal);
            };
            if closing {
                end();
            }
            closing = true;
            let closer = closer.clone();
            std::thread::spawn(move || {
                closer.close();
                end();
            });
        }
    });
    Ok(())
}

fn main() -> eframe::Result {
    let mut sim = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--sim" => sim = true,
            _ => {
                println!(
                    "Usage: ntag-studio [--sim]\n\n  --sim  add simulated tags: NTAG21x, MIFARE Classic, MIFARE DESFire and NTAG424 DNA"
                );
                return Ok(());
            }
        }
    }
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title("NTAG Studio")
            .with_app_id("ntag-studio")
            .with_inner_size([1120.0, 780.0])
            .with_min_inner_size([860.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native(
        "ntag-studio",
        options,
        Box::new(move |cc| {
            let app = app::App::new(&cc.egui_ctx, sim, log::default_path());
            #[cfg(unix)]
            handle_signals(app.closer())?;
            Ok(Box::new(app))
        }),
    )
}

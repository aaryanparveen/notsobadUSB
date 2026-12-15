#![windows_subsystem = "windows"]

fn main() -> eframe::Result {
    let options = eframe::NativeOptions::default();
    eframe::run_simple_native("goodUSB", options, |ctx, _frame| {
        eframe::egui::CentralPanel::default().show(ctx, |ui| {
            ui.label("goodUSB");
        });
    })
}

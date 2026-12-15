//! Console probe: arms the engine and prints every event for N seconds.
//! `cargo run --example probe -- 20`

use notsobadusb::engine::{Engine, Event};

fn main() {
    let secs: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let (engine, rx) = Engine::start(Box::new(|| {}));
    std::thread::sleep(std::time::Duration::from_millis(300));
    engine.arm();
    let internal = engine.shared.internal.read().unwrap();
    println!(
        "internal (kept on unplug): {} of {}",
        internal.len(),
        engine.shared.baseline.read().unwrap().len()
    );
    for id in internal
        .iter()
        .filter(|i| i.starts_with("USB\\") || i.starts_with("HID\\"))
        .take(8)
    {
        println!("  {id}");
    }
    drop(internal);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while std::time::Instant::now() < end {
        if let Ok(s) = rx.recv_timeout(std::time::Duration::from_millis(200)) {
            match &s.ev {
                Event::Iface(i) => println!(
                    "{} {} {} new={} usb={} root={:?}\n    {}",
                    s.clock,
                    if i.arrival { "+" } else { "-" },
                    i.class.label(),
                    i.is_new,
                    i.on_usb,
                    i.usb_root,
                    i.instance
                ),
                ev => println!("{} {:?}", s.clock, ev),
            }
        }
    }
    engine.shutdown();
    std::thread::sleep(std::time::Duration::from_millis(300));
}

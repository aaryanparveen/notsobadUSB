//! Prints a full report for every present USB device.
//! `cargo run --example inspect` (add `-- --props` for every PnP property)

use notsobadusb::device::{self, ids, risk::Behaviour};

fn main() {
    let all_props = std::env::args().any(|a| a == "--props");
    for id in device::present_usb_devices() {
        let r = device::inspect(&id, &Behaviour::default());
        println!(
            "\n=== {} · {} · {}  [{} {}] ({} ms)",
            r.title,
            r.vendor_label,
            r.vid_pid(),
            r.risk.level.label(),
            r.risk.score,
            r.inspect_ms
        );
        println!(
            "    instance {}  serial {:?} (unique={})  location {:?}",
            r.instance, r.serial, r.serial_is_unique, r.location
        );
        println!(
            "    surfaces {:?}",
            r.surfaces.iter().map(|s| s.label()).collect::<Vec<_>>()
        );
        println!("    verdict  {}", r.risk.summary);
        for x in &r.risk.reasons {
            println!("      +{:>3} {}", x.weight, x.text);
        }
        if let Some(u) = &r.usb {
            let d = &u.device;
            println!(
                "    usb {} · bcdUSB {} · class {:02X}/{:02X}/{:02X} ({}) · bcdDevice {} · EP0 {} · port {} addr {}",
                u.speed.label(),
                ids::bcd(d.bcd_usb),
                d.class,
                d.subclass,
                d.protocol,
                ids::class_name(d.class),
                ids::bcd(d.bcd_device),
                d.max_packet0,
                u.port,
                u.address
            );
            println!(
                "    strings mfr={:?} prod={:?} serial={:?} langs={:04X?}",
                u.manufacturer, u.product, u.serial, u.languages
            );
            if let Some(c) = &u.config {
                println!(
                    "    config #{} {} mA self={} wake={} ifaces={} iads={} anomalies={:?}",
                    c.value,
                    c.max_power_ma,
                    c.self_powered(),
                    c.remote_wakeup(),
                    c.interfaces.len(),
                    c.iads.len(),
                    c.anomalies
                );
                for i in &c.interfaces {
                    println!(
                        "      if{} alt{} {:02X}/{:02X}/{:02X} {} {:?} eps={} hid={:?} report={}",
                        i.number,
                        i.alt,
                        i.class,
                        i.subclass,
                        i.protocol,
                        ids::interface_triple(i.class, i.subclass, i.protocol)
                            .unwrap_or(ids::class_name(i.class)),
                        i.name,
                        i.endpoints.len(),
                        i.hid.as_ref().map(|h| h.report_len),
                        i.report_descriptor.as_ref().map(|r| r.len()).unwrap_or(0)
                    );
                    for e in &i.endpoints {
                        println!(
                            "         ep 0x{:02X} {} {} max {} int {}",
                            e.address,
                            if e.dir_in() { "IN " } else { "OUT" },
                            e.transfer(),
                            e.max_packet,
                            e.interval
                        );
                    }
                }
            }
            if !u.bos.is_empty() {
                println!(
                    "    bos caps {:?}",
                    u.bos.iter().map(|b| b.kind).collect::<Vec<_>>()
                );
            }
            if !u.errors.is_empty() {
                println!("    usb errors {:?}", u.errors);
            }
        }
        for h in &r.hid {
            println!(
                "    hid {} {:04X}:{:04X} in{} out{} feat{} led={} keys={:?} mfr={:?} prod={:?} ser={:?}",
                h.usage_name(),
                h.vid,
                h.pid,
                h.input_len,
                h.output_len,
                h.feature_len,
                h.has_led_output,
                h.key_usage_range,
                h.manufacturer,
                h.product,
                h.serial
            );
        }
        for d in &r.disks {
            println!(
                "    disk {:?} {:?} rev {:?} serial {:?} bus {:?} size {:?} style {:?} parts {} vols {:?}",
                d.vendor,
                d.product,
                d.revision,
                d.serial,
                d.bus_type,
                d.size,
                d.partition_style,
                d.partitions.len(),
                d.volumes
                    .iter()
                    .map(|v| (
                        v.mount_points.clone(),
                        v.filesystem.clone(),
                        v.label.clone()
                    ))
                    .collect::<Vec<_>>()
            );
        }
        for n in &r.nets {
            println!(
                "    net {} {} mac {} up={} ip {:?}",
                n.friendly, n.description, n.mac, n.oper_up, n.ipv4
            );
        }
        for (i, p) in &r.ports {
            println!("    com {p} ({i})");
        }
        for n in &r.nodes {
            println!(
                "    {}node {} · {} · svc {:?} · stack {:?} · problem {:?}",
                "  ".repeat(n.depth),
                n.instance,
                n.description,
                n.service,
                n.stack,
                n.problem
            );
            if all_props {
                for p in &n.props {
                    println!("        {} = {}", p.name, p.value.replace('\n', " | "));
                }
            }
        }
    }
}

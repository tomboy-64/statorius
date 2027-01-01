use super::*;
use crate::app::test_support::{Screen, test_app};
use crate::net::mtu::Message;

fn form(target: &str, port: &str, largest: &str) -> MtuForm {
    MtuForm { target: target.to_owned(), port: port.to_owned(), largest: largest.to_owned(), ..MtuForm::default() }
}

#[test]
fn the_form_is_checked() {
    let request = form(" example.com ", " 443 ", "").request().unwrap();
    assert_eq!((request.target.as_str(), request.port, request.largest), ("example.com", Some(443), None));
    assert_eq!(form("192.0.2.1", "", "1492").request().unwrap().largest, Some(1492));

    for (form, error) in [
        (form("", "443", ""), "Enter an IP address or a hostname"),
        (form("host", "0", ""), "not a TCP port"),
        (form("host", "https", ""), "not a TCP port"),
        (form("host", "443", "575"), "between 576 and 65535"),
        (form("2001:db8::1", "443", "1279"), "between 1280 and 65535"),
        (form("host", "443", "big"), "between 576 and 65535"),
        (MtuForm { ping: false, ..form("host", "", "") }, "Enter a TCP port"),
        (MtuForm { ping: false, tcp: false, ..form("host", "443", "") }, "Tick"),
    ] {
        let found = form.request().unwrap_err();
        assert!(found.contains(error), "{found}");
    }
    // The port isn't used then.
    assert_eq!(MtuForm { tcp: false, ..form("host", "x", "") }.request().unwrap().port, None);
}

#[test]
fn scales_have_round_labels() {
    assert_eq!(ticks(1280, 1500), [1280, 1320, 1360, 1400, 1440, 1480, 1500]);
    for (low, high) in [(576, 1500), (1280, 1281), (1280, 9000), (1280, 65_535), (576, 577)] {
        let ticks = ticks(low, high);
        assert!(
            ticks.len() <= 10 && ticks.is_sorted() && ticks.first() == Some(&low) && ticks.last() == Some(&high),
            "{ticks:?}"
        );
    }
}

#[test]
fn the_scale_fits_small_sizes() {
    let mut scan = Scan::new(form("192.0.2.1", "", "1000").request().unwrap());
    assert_eq!(scale_ends(&scan), (1280, 1500));
    (scan.base, scan.largest) = (1000, Some(1000));
    assert_eq!(scale_ends(&scan), (0, 1000));
}

#[test]
fn a_scan_is_started_shown_and_stopped() {
    let mut screen = Screen::new(test_app());
    screen.click("MTU");
    screen.click("Scan");
    assert!(screen.shows("Enter an IP address or a hostname") && screen.mtu_scans.try_recv().is_err());

    // Enter starts it from every field: target, port and largest size.
    screen.write(0, "192.0.2.99");
    for field in 0..3 {
        screen.write(field, ["192.0.2.99", "8443", "1400"][field]);
        screen.press_enter();
        let Ok(MtuCommand::Start(request)) = screen.mtu_scans.try_recv() else { panic!("field {field}") };
        assert_eq!(request.target, "192.0.2.99");
    }
    assert!(!screen.shows("Enter an IP address or a hostname"));

    let mut scan = Scan::new(screen.app.mtu.form.request().unwrap());
    scan.doing = "ping, 1432 bytes".to_owned();
    scan.largest = Some(1500);
    (scan.ping.passed, scan.ping.too_big) = (Some(1420), Some(1440));
    screen.app.mtu.state.set(scan.clone());
    screen.draw();
    assert!(
        screen.shows("1420 \u{2013} 1439") && screen.shows("so far") && screen.shows("Step 1 of 5: ping, 1432 bytes")
    );
    // One at a time.
    screen.press_enter();
    assert!(screen.mtu_scans.try_recv().is_err());
    screen.click("Stop");
    assert!(matches!(screen.mtu_scans.try_recv(), Ok(MtuCommand::Stop)));

    scan.ping.too_big = Some(1421);
    (scan.baseline.sent, scan.baseline.mean, scan.baseline.deviation) = (10, 0.000_074, 0.000_012);
    scan.icmp.silent = true;
    scan.end = Some((End::Finished, std::time::Duration::from_secs(3)));
    let entry = LogEntry {
        at: std::time::Duration::from_millis(1500),
        probe: crate::net::mtu::Probe::Ping,
        size: Some(1421),
        tries: "3/3".to_owned(),
        outcome: Outcome::TooBig,
        rtt: None,
        detail: "no answer 3 times".to_owned(),
    };
    scan.log.push(entry);
    screen.app.mtu.state.set(scan.clone());
    screen.draw();
    for text in ["MSS 1380", "Finished in 3.0 s", "74.0µs ± 12.0µs", "Black hole above 1420 bytes", "no answer 3 times"]
    {
        assert!(screen.shows(text), "{text}: {:?}", screen.texts());
    }
    assert!(screen.texts().contains(&("too big".to_owned(), AMBER)));
    let report = report(&scan);
    for text in [
        "MTU scan of 192.0.2.99, TCP port 8443",
        "Path MTU            1420 (MSS 1380)",
        "* Black hole",
        "1.500 s  Ping      1421  3/3  too big",
    ] {
        assert!(report.contains(text), "{text}: {report}");
    }

    (scan.ping.passed, scan.end) = (None, Some((End::Failed, std::time::Duration::from_secs(3))));
    scan.problems.push(Message::new(Severity::Bad, "Port 8443 is closed", ""));
    screen.app.mtu.state.set(scan);
    screen.draw();
    assert!(screen.shows("unknown") && screen.shows("Port 8443 is closed"));
}

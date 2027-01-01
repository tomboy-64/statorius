use super::form::PingMethodChoice;
use super::target::{expand_target_part, hostname_in};
use super::*;
use crate::app::test_support::{ListFile, Screen, TestApp, test_app};
use crate::net::dns_ping::DnsPingQuery;
use crate::net::dns_ping::{AnswerContent, DnsReply};
use crate::net::dns_query::{DnsAnswer, ResponseFlags};
use crate::net::http_ping::HttpRequest;
use crate::net::tls::{CertReport, Problem};
use crate::state::{DEFAULT_ICMP_PAYLOAD_SIZE, PingResult};
use hickory_resolver::proto::rr::RecordType;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn literals_cidr_and_hostnames_are_told_apart() {
    assert_eq!(expand_target_part("10.0.0.1"), Some(Ok(vec![(ip("10.0.0.1"), 0)])));
    assert_eq!(expand_target_part("10.0.0.0/30"), Some(Ok(vec![(ip("10.0.0.1"), 0), (ip("10.0.0.2"), 0)])));
    assert_eq!(expand_target_part("example.com"), None);
}

#[test]
fn link_local_targets_carry_their_interface() {
    assert_eq!(expand_target_part("fe80::1%3"), Some(Ok(vec![(ip("fe80::1"), 3)])));
    let err = expand_target_part("fe80::1").unwrap().unwrap_err();
    assert!(err.contains("needs an interface"), "{err}");
    assert!(expand_target_part("2001:db8::1%3").unwrap().is_err());
}

#[test]
fn the_host_field_follows_the_target() {
    for address in ["", " ", "10.0.0.1", "10.0.0.1, ::1", "10.0.0.0/24", "fe80::1%eth0", "http://10.0.0.1:81/x"] {
        assert_eq!(hostname_in(address), None, "{address:?}");
    }
    assert_eq!(hostname_in(" example.com ").as_deref(), Some("example.com"));
    assert_eq!(hostname_in("http://example.com/x").as_deref(), Some("example.com"));
}

#[test]
fn ipv6_ranges_are_refused() {
    assert!(expand_target_part("2001:db8::/64").unwrap().is_err());
}

/// Starts requested so far, as `address method`.
fn started(t: &mut TestApp) -> Vec<String> {
    let mut starts = Vec::new();
    while let Ok(command) = t.pings.try_recv() {
        let WorkerCommand::Start(r) = command else { panic!("{command:?}") };
        starts.push(format!("{} {}", scope::format_target(r.target, r.scope), r.method.label()));
    }
    starts
}

#[test]
fn ranges_are_expanded_to_their_hosts() {
    let hosts = |s: &str| expand_target_part(s).unwrap().map(|a| a.len());
    assert_eq!(hosts("10.0.0.77/24"), Ok(254));
    assert_eq!(hosts("10.0.0.0/23"), Ok(510));
    assert_eq!(hosts("10.0.0.0/31"), Ok(2));
    assert_eq!(hosts("10.0.0.5/32"), Ok(1));
    assert_eq!(hosts("255.255.255.255/32"), Ok(1));
    for refused in ["10.0.0.0/22", "0.0.0.0/0", "10.0.0.0/33", "10.0.0.0/x", "10.0.0.0/"] {
        assert!(hosts(refused).is_err(), "{refused}");
    }
}

#[test]
fn a_large_sweep_is_queued_completely() {
    let mut t = test_app();
    t.app.ping.form.target = "10.0.0.0/23, 192.0.2.1".to_owned();
    t.app.ping.submit(&[]);
    assert_eq!(t.app.ping.error, None);
    assert_eq!(started(&mut t).len(), 511);
}

#[test]
fn the_sweep_limit_holds_for_all_ranges_together() {
    let mut t = test_app();
    t.app.ping.form.target = "10.0.0.0/23, 10.0.2.0/23".to_owned();
    t.app.ping.submit(&[]);
    assert!(t.app.ping.error.as_ref().unwrap().contains("1020 addresses"), "{:?}", t.app.ping.error);
    assert!(started(&mut t).is_empty());
}

#[test]
fn the_fields_decide_the_method() {
    use PingMethodChoice::*;
    let mut t = test_app();
    t.app.ping.form.target = "192.0.2.1".to_owned();
    for (choice, port, expected) in [
        (Icmp, "ignored", Ok("ICMP")),
        (Tcp, "", Err("Enter a port")),
        (Tcp, " 443 ", Ok("TCP/443")),
        (Tcp, "65536", Err("port")),
        (Udp, "0", Err("1 to 65535")),
        (Udp, "5000", Ok("UDP/5000")),
        (Udp, "-1", Err("port")),
        (Http, "", Ok("HTTP/80")),
        (Http, "8080", Ok("HTTP/8080")),
        (Dns, "", Ok("DNS/53")),
        (Dns, "x", Err("port")),
    ] {
        t.app.ping.form.method = choice;
        t.app.ping.form.port = port.to_owned();
        t.app.ping.submit(&[]);
        match expected {
            Ok(label) => {
                assert_eq!(t.app.ping.error, None);
                assert_eq!(started(&mut t), [format!("192.0.2.1 {label}")]);
            }
            Err(text) => {
                assert!(t.app.ping.error.as_ref().unwrap().contains(text), "{:?}", t.app.ping.error);
                assert!(started(&mut t).is_empty());
            }
        }
    }
    t.app.ping.form.method = Icmp;
    for bad in ["big", "-1", "65508", "18446744073709551615"] {
        t.app.ping.form.icmp_size = bad.to_owned();
        assert!(t.app.ping.form.ping_method(None).is_err(), "{bad}");
    }
    t.app.ping.form.icmp_size = "65507".to_owned();
    assert_eq!(t.app.ping.form.ping_method(None), Ok(PingMethod::Icmp { payload_size: 65_507 }));
    t.app.ping.form.icmp_size = String::new();
    assert_eq!(t.app.ping.form.ping_method(None), Ok(PingMethod::Icmp { payload_size: DEFAULT_ICMP_PAYLOAD_SIZE }));
}

#[test]
fn a_pasted_https_url_fills_the_fields() {
    let mut t = test_app();
    t.app.ping.form.method = PingMethodChoice::Http;
    t.app.ping.form.target = "https://192.0.2.1:8443/status".to_owned();
    t.app.ping.submit(&[]);
    assert_eq!(t.app.ping.form.target, "192.0.2.1");
    assert_eq!((t.app.ping.form.port.as_str(), t.app.ping.form.http_tls), ("8443", true));
    assert_eq!(t.app.ping.form.http_path, "/status");
    assert_eq!(started(&mut t), ["192.0.2.1 HTTPS/8443"]);
}

#[test]
fn a_pasted_url_replaces_the_host_field() {
    let mut t = test_app();
    t.app.ping.form.method = PingMethodChoice::Http;
    t.app.ping.form.http_host = "old.example".to_owned();
    t.app.ping.form.target = "http://192.0.2.1/status".to_owned();
    t.app.ping.submit(&[]);
    let Ok(WorkerCommand::Start(started)) = t.pings.try_recv() else { panic!("not started") };
    let PingMethod::Http { port, request } = started.method else { panic!("not HTTP") };
    assert_eq!(request.url(started.target, port), "http://192.0.2.1/status");
    assert_eq!(t.app.ping.form.http_host, "");
}

#[test]
fn the_count_is_empty_or_positive() {
    let mut t = test_app();
    for (text, count) in [("", Some(None)), (" 3 ", Some(Some(3))), ("0", None), ("-1", None), ("x", None)] {
        t.app.ping.form.count = text.to_owned();
        assert_eq!(t.app.ping.form.ping_count().ok(), count, "{text:?}");
    }
}

/// Submits a hostname and answers its lookup.
fn resolve(t: &mut TestApp, answer: Result<Vec<IpAddr>, String>) {
    t.app.ping.form.target = "example.com".to_owned();
    t.app.ping.submit(&[]);
    let Ok(DnsCommand::Resolve { name, respond_to, .. }) = t.lookups.try_recv() else { panic!("no lookup") };
    assert_eq!(name, "example.com");
    respond_to.send(answer).unwrap();
    t.app.ping.poll_lookups();
}

#[test]
fn a_hostname_is_pinged_once_resolved() {
    let addresses = vec![ip("2001:db8::1"), ip("192.0.2.1"), ip("192.0.2.2")];
    let mut t = test_app();
    resolve(&mut t, Ok(addresses.clone()));
    assert_eq!(started(&mut t), ["2001:db8::1 ICMP", "192.0.2.1 ICMP", "192.0.2.2 ICMP"]);

    t.app.ping.form.method = PingMethodChoice::Tcp;
    t.app.ping.form.port = "22".to_owned();
    resolve(&mut t, Ok(addresses));
    assert_eq!(started(&mut t), ["192.0.2.1 TCP/22"]);

    resolve(&mut t, Err("NXDOMAIN".to_owned()));
    assert!(started(&mut t).is_empty());
    assert_eq!(t.app.ping.failed_lookup, Some(("example.com".to_owned(), "NXDOMAIN".to_owned())));
}

#[test]
fn a_saved_target_list_loads_the_same_addresses() {
    let file = ListFile::new("targets.ips");
    let mut t = test_app();
    let icmp = PingMethod::Icmp { payload_size: 56 };
    for (target, method) in [
        ("192.0.2.1", icmp.clone()),
        ("192.0.2.1", PingMethod::Tcp { port: 22 }), // one line per address
        ("2001:db8::1", icmp),
    ] {
        t.app.ping.state.ensure_target(ip(target), 0, method, None, Some("name".to_owned()));
    }
    // The extension is added.
    t.app.ping.lists.save(&t.app.ping.state.snapshot(), file.name.trim_end_matches(".ips"), false);
    assert!(!t.app.ping.lists.dialog.message().unwrap().0, "{:?}", t.app.ping.lists.dialog.message());

    let mut t = test_app();
    t.app.ping.lists.load(&file.name);
    t.app.ping.poll(&[]);
    assert_eq!(started(&mut t), ["192.0.2.1 ICMP", "2001:db8::1 ICMP"]);
    assert_eq!(t.app.ping.lists.errors, None);
}

#[test]
fn a_loaded_list_resolves_names_and_reports_bad_lines() {
    let file = ListFile::new("mixed.ips");
    std::fs::write(&file.path, "good.example\r\n\r\n  192.0.2.1  \nfe80::1\nbad.example\n").unwrap();
    let mut t = test_app();
    t.app.ping.lists.load(&file.name);
    t.app.ping.poll(&[]);
    for (expected, answer) in [("good.example", Ok(vec![ip("192.0.2.9")])), ("bad.example", Err("NXDOMAIN".to_owned()))]
    {
        t.app.ping.poll(&[]);
        let Ok(DnsCommand::Resolve { name, respond_to, .. }) = t.lookups.try_recv() else { panic!("no lookup") };
        assert_eq!(name, expected);
        assert!(started(&mut t).is_empty(), "started before the list was complete");
        respond_to.send(answer).unwrap();
    }
    t.app.ping.poll(&[]);
    assert_eq!(started(&mut t), ["192.0.2.1 ICMP", "192.0.2.9 ICMP"]);
    let errors = t.app.ping.lists.errors.unwrap();
    assert_eq!(errors.len(), 2);
    assert!(errors[0].starts_with("fe80::1: ") && errors[1] == "bad.example: NXDOMAIN", "{errors:?}");
}

#[test]
fn a_loaded_list_can_have_ranges() {
    let file = ListFile::new("ranges.ips");
    std::fs::write(
        &file.path,
        "192.0.2.2\n192.0.2.0/30\n10.0.0.0/x\n2001:db8::/64\n10.0.0.0/23\n10.9.0.0/29\n10.9.0.1\n",
    )
    .unwrap();
    let mut t = test_app();
    t.app.ping.lists.load(&file.name);
    t.app.ping.poll(&[]);
    let started = started(&mut t);
    assert_eq!(started[..2], ["192.0.2.2 ICMP", "192.0.2.1 ICMP"]);
    // The /23 and the /30 have exactly 512 addresses, so the /29 is too much. A
    // single address isn't.
    assert_eq!(started.len(), 2 + 510 + 1);
    let errors = t.app.ping.lists.errors.unwrap();
    assert_eq!(errors.len(), 3, "{errors:?}");
    assert_eq!(errors[0], "'10.0.0.0/x': invalid prefix length");
    assert!(errors[1].starts_with("2001:db8::/64: IPv6"), "{errors:?}");
    assert!(errors[2].starts_with("10.9.0.0/29: too many addresses"), "{errors:?}");
}

#[test]
fn names_are_looked_up_on_every_checked_server() {
    let mut t = test_app();
    let (system, unchecked, added) = (ip("192.0.2.1").into(), ip("192.0.2.2").into(), ip("192.0.2.3").into());
    t.app.dns.shared.set(vec![system, unchecked]);
    t.app.dns.selected.insert(unchecked, false);
    t.app.dns.manual_servers.push(added);
    let mut screen = Screen::new(t);
    screen.write(0, "example.com");
    screen.press_enter();
    let file = ListFile::new("lookup.ips");
    std::fs::write(&file.path, "example.org\n").unwrap();
    screen.app.ping.lists.load(&file.name);
    screen.draw();
    for expected in ["example.com", "example.org"] {
        let Ok(DnsCommand::Resolve { name, servers, .. }) = screen.lookups.try_recv() else { panic!("no lookup") };
        assert_eq!((name.as_str(), servers), (expected, vec![system, added]));
    }
}

#[test]
fn lookups_start_their_pings_on_any_tab() {
    let mut screen = Screen::new(test_app());
    screen.write(0, "example.com");
    screen.press_enter();
    let file = ListFile::new("tabs.ips");
    std::fs::write(&file.path, "example.org\n").unwrap();
    screen.app.ping.lists.load(&file.name);
    screen.click("About");
    for address in ["192.0.2.1", "192.0.2.2"] {
        let Ok(DnsCommand::Resolve { respond_to, .. }) = screen.lookups.try_recv() else { panic!("no lookup") };
        respond_to.send(Ok(vec![ip(address)])).unwrap();
    }
    screen.draw();
    assert_eq!(started(&mut screen), ["192.0.2.1 ICMP", "192.0.2.2 ICMP"]);
}

#[test]
fn several_targets_that_are_not_all_addresses_say_what_is_wrong() {
    let mut t = test_app();
    for (text, expected) in
        [("192.0.2.1, web.example", "Enter 'web.example' on its own"), ("192.0.2.1 192.0.2.2", "commas")]
    {
        t.app.ping.form.target = text.to_owned();
        t.app.ping.submit(&[]);
        assert!(t.app.ping.error.as_ref().unwrap().contains(expected), "{:?}", t.app.ping.error);
        assert!(started(&mut t).is_empty() && t.lookups.try_recv().is_err());
    }
}

#[test]
fn errors_go_away_with_their_cause() {
    let mut screen = Screen::new(test_app());
    screen.write(0, "192.0.2.1");
    screen.choose(0, "TCP");
    screen.press_enter();
    screen.write(0, "192.0.2.1");
    screen.press_enter();
    assert!(screen.shows("Enter a port"));
    screen.choose(0, "UDP");
    assert!(!screen.shows("Enter a port"));
    screen.click("\u{1F4C1}");
    screen.type_text("test-there-is-no-such-list");
    screen.press_enter();
    assert!(screen.shows("Failed to open"));
    screen.click("Cancel");
    assert!(!screen.shows("Failed to open"));
}

#[test]
fn a_slow_lookup_holds_up_nothing() {
    let mut screen = Screen::new(test_app());
    for name in ["slow.example", "slow.example", "other.example"] {
        screen.write(0, name);
        screen.press_enter();
    }
    screen.write(0, "192.0.2.1");
    screen.press_enter();
    assert_eq!(started(&mut screen), ["192.0.2.1 ICMP"]);
    let mut lookups = Vec::new();
    while let Ok(DnsCommand::Resolve { name, respond_to, .. }) = screen.lookups.try_recv() {
        lookups.push((name, respond_to));
    }
    assert_eq!(lookups.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["slow.example", "other.example"]);
    assert!(screen.shows("resolving"));
    let (_, other) = lookups.pop().unwrap();
    other.send(Ok(vec![ip("192.0.2.2")])).unwrap();
    screen.draw();
    assert_eq!(started(&mut screen), ["192.0.2.2 ICMP"]);
    // The failure is shown although something else has been typed.
    let (_, slow) = lookups.pop().unwrap();
    slow.send(Err("request timed out".to_owned())).unwrap();
    screen.draw();
    assert!(screen.shows("slow.example: request timed out") && !screen.shows("resolving"));
    assert_ne!(screen.color("192.0.2.1"), egui::Color32::RED);
    screen.press_enter();
    assert!(!screen.shows("request timed out"));
}

#[test]
fn a_failed_lookup_is_shown_despite_spaces_around_the_name() {
    let mut screen = Screen::new(test_app());
    screen.write(0, " nowhere.example ");
    screen.press_enter();
    let Ok(DnsCommand::Resolve { respond_to, .. }) = screen.lookups.try_recv() else { panic!("no lookup") };
    respond_to.send(Err("NXDOMAIN".to_owned())).unwrap();
    screen.draw();
    assert_eq!(screen.color("nowhere.example"), egui::Color32::RED);
    screen.write(0, "other.example");
    assert_ne!(screen.color("other.example"), egui::Color32::RED);
}

#[test]
fn a_list_opened_while_another_one_loads_waits_for_it() {
    let mut t = test_app();
    let files = ["first.ips", "second.ips"].map(ListFile::new);
    std::fs::write(&files[0].path, "good.example\n192.0.2.1\nfe80::1\n").unwrap();
    std::fs::write(&files[1].path, "192.0.2.2\nfe80::2\n").unwrap();
    t.app.ping.lists.load(&files[0].name);
    t.app.ping.poll(&[]);
    t.app.ping.lists.load(&files[1].name);
    t.app.ping.poll(&[]);
    let Ok(DnsCommand::Resolve { respond_to, .. }) = t.lookups.try_recv() else { panic!("no lookup") };
    respond_to.send(Ok(vec![ip("192.0.2.9")])).unwrap();
    for _ in 0..3 {
        t.app.ping.poll(&[]);
    }
    assert_eq!(started(&mut t), ["192.0.2.1 ICMP", "192.0.2.9 ICMP", "192.0.2.2 ICMP"]);
    assert_eq!(t.app.ping.lists.errors.unwrap().len(), 2);
}

/// The channel of the test takes 8 lookups, that of the program as many as
/// run at the same time.
#[test]
fn a_list_looks_up_several_names_at_once() {
    let file = ListFile::new("many.ips");
    let names: Vec<String> = (0..20).map(|n| format!("{n}.example\n")).collect();
    std::fs::write(&file.path, names.concat()).unwrap();
    let mut t = test_app();
    t.app.ping.lists.load(&file.name);
    let mut lookups = Vec::new();
    for expected in [8, 16, 16] {
        t.app.ping.poll(&[]);
        while let Ok(DnsCommand::Resolve { respond_to, .. }) = t.lookups.try_recv() {
            lookups.push(respond_to);
        }
        assert_eq!(lookups.len(), expected);
    }
    // The answers come in any order, a slow one holds up no other lookup.
    let answer = |n: usize, respond_to: oneshot::Sender<_>| {
        respond_to.send(Ok(vec![ip(&format!("192.0.2.{n}"))])).unwrap();
    };
    let first = lookups.remove(0);
    for (n, lookup) in lookups.drain(..).enumerate().rev() {
        answer(n + 1, lookup);
    }
    t.app.ping.poll(&[]);
    for n in 16..20 {
        let Ok(DnsCommand::Resolve { respond_to, .. }) = t.lookups.try_recv() else { panic!("no lookup") };
        answer(n, respond_to);
    }
    t.app.ping.poll(&[]);
    assert!(started(&mut t).is_empty(), "started before the list was complete");
    answer(0, first);
    t.app.ping.poll(&[]);
    assert_eq!(started(&mut t), (0..20).map(|n| format!("192.0.2.{n} ICMP")).collect::<Vec<_>>());
    assert_eq!(t.app.ping.lists.errors, None);
}

#[test]
fn an_empty_target_list_is_not_saved() {
    let file = ListFile::new("empty.ips");
    let mut t = test_app();
    t.app.ping.lists.save(&t.app.ping.state.snapshot(), &file.name, true);
    assert!(t.app.ping.lists.dialog.message().unwrap().1.contains("no targets"));
    assert!(!file.path.exists());
}

#[test]
fn a_missing_list_is_an_error() {
    let mut t = test_app();
    t.app.ping.lists.load("test-there-is-no-such-list");
    // Nothing is being loaded that would end with another message.
    t.app.ping.poll(&[]);
    assert!(t.app.ping.lists.dialog.message().unwrap().0);
}

#[test]
fn ssl_is_struck_out_while_it_is_off() {
    let mut screen = Screen::new(test_app());
    screen.choose(0, "HTTP");
    for on in [false, true, false] {
        assert_eq!((screen.app.ping.form.http_tls, screen.is_struck_out("SSL")), (on, !on));
        screen.click("SSL");
    }
}

#[test]
fn a_long_url_leaves_the_buttons_in_the_window() {
    let mut screen = Screen::new(test_app());
    let request = HttpRequest::new("www.example.com", &"long/".repeat(200), false).unwrap();
    let method = PingMethod::Http { port: 80, request: Arc::new(request) };
    let key = method.key(ip("192.0.2.1"), 0);
    screen.app.ping.state.ensure_target(ip("192.0.2.1"), 0, method, None, None);
    screen.draw();
    screen.click("History");
    assert!(screen.app.ping.history_open.contains(&key));
}

#[test]
fn the_field_keeps_the_keyboard_after_enter() {
    let mut screen = Screen::new(test_app());
    screen.write(0, "192.0.2.1");
    screen.press_enter();
    screen.type_text("0");
    screen.press_enter();
    assert_eq!(started(&mut screen), ["192.0.2.1 ICMP", "192.0.2.10 ICMP"]);
}

#[test]
fn enter_starts_the_ping_from_every_field() {
    for (method, fields) in [
        ("ICMP", &["192.0.2.1", "100", "3"][..]),
        ("TCP", &["192.0.2.1", "443", "3"]),
        ("UDP", &["192.0.2.1", "53", "3"]),
        ("HTTP", &["192.0.2.1", "8080", "3", "/path", "example.com"]),
        ("DNS", &["192.0.2.1", "53", "3", "example.com"]),
    ] {
        let mut screen = Screen::new(test_app());
        if method != "ICMP" {
            screen.choose(0, method);
        }
        // Without a target it says so.
        screen.write(1, fields[1]);
        screen.press_enter();
        assert!(screen.shows("Enter a target") && started(&mut screen).is_empty(), "{method}");
        for (n, text) in fields.iter().enumerate() {
            screen.write(n, text);
            assert!(started(&mut screen).is_empty(), "{method}: typing {text}");
            screen.press_enter();
            assert_eq!(started(&mut screen).len(), 1, "{method}: {text}");
        }
        assert!(!screen.shows("Enter a target"));
    }
}

#[test]
fn a_target_is_entered_and_controlled_with_the_mouse() {
    let mut screen = Screen::new(test_app());
    screen.write(0, "192.0.2.1");
    screen.choose(0, "TCP");
    screen.click_nth("Ping", 1); // after the tab
    assert!(screen.shows("port") && started(&mut screen).is_empty());
    screen.write(1, "443");
    screen.write(2, "3"); // count
    screen.write(0, "192.0.2.1");
    screen.press_enter();
    assert_eq!(started(&mut screen), ["192.0.2.1 TCP/443"]);

    let method = PingMethod::Tcp { port: 443 };
    let key = method.key(ip("192.0.2.1"), 0);
    screen.app.ping.state.ensure_target(ip("192.0.2.1"), 0, method, Some(3), Some("web".to_owned()));
    screen.draw();
    assert!(screen.shows("TCP/443") && screen.shows("web") && screen.shows("0s ago*"));
    screen.click("\u{23f9}");
    assert!(matches!(screen.pings.try_recv(), Ok(WorkerCommand::Stop(k)) if k == key));
    screen.app.ping.state.set_running(&key, false);
    screen.draw();
    screen.click("\u{25b6}");
    // Resumes with everything it was started with.
    let Ok(WorkerCommand::Start(r)) = screen.pings.try_recv() else { panic!("not resumed") };
    assert_eq!((r.method.key(r.target, r.scope), r.count, r.label.as_deref()), (key.clone(), Some(3), Some("web")));
    screen.click("X");
    assert!(matches!(screen.pings.try_recv(), Ok(WorkerCommand::Delete(k)) if k == key));
}

#[test]
fn the_method_decides_which_fields_are_shown() {
    let mut screen = Screen::new(test_app());
    assert!(screen.shows("Payload size:") && !screen.shows("Port:"));
    for (method, port) in [("UDP", "53"), ("DNS", "53"), ("HTTP", "80")] {
        screen.choose(0, method);
        assert!(screen.shows("Port:") && screen.shows(port), "{method}: {:?}", screen.texts());
    }
    screen.click("SSL");
    assert!(screen.app.ping.form.http_tls && screen.shows("443"));
    assert!(screen.shows("Path:") && screen.shows("the IP address"));
    // A hostname target is also the host to ask for.
    screen.write(0, "www.example.com");
    assert!(!screen.shows("the IP address"));

    screen.choose(0, "DNS");
    assert!(screen.shows("Ask for:"));
    screen.choose(1, "PTR");
    assert!(screen.app.ping.form.dns_type == RecordType::PTR && screen.shows("203.0.113.5"));
    screen.click("TCP");
    assert!(screen.app.ping.form.dns_use_tcp);
}

#[test]
fn a_hostname_shows_its_lookup_and_turns_red_if_it_fails() {
    let mut screen = Screen::new(test_app());
    screen.write(0, "no.example");
    screen.press_enter();
    assert!(screen.shows("resolving"));
    let Ok(DnsCommand::Resolve { respond_to, .. }) = screen.lookups.try_recv() else { panic!("no lookup") };
    respond_to.send(Err("NXDOMAIN".to_owned())).unwrap();
    screen.draw();
    assert!(!screen.shows("resolving"));
    assert_eq!(screen.color("no.example"), egui::Color32::RED);
    assert!(screen.shows("NXDOMAIN"));
    // Another text is no failure yet.
    screen.write(0, "yes.example");
    assert_ne!(screen.color("yes.example"), egui::Color32::RED);
    assert!(!screen.shows("NXDOMAIN"));
}

#[test]
fn target_lists_are_saved_and_opened_with_the_icons() {
    let file = ListFile::new("clicked.ips");
    let mut screen = Screen::new(test_app());
    let icmp = PingMethod::Icmp { payload_size: 56 };
    screen.app.ping.state.ensure_target(ip("192.0.2.1"), 0, icmp, None, None);
    screen.click("\u{1F4BE}");
    screen.write(3, "never.ips");
    screen.click("Cancel");
    assert!(!screen.shows("Save as:"));
    screen.click("\u{1F4BE}");
    screen.write(3, &file.name);
    screen.click("Save");
    assert_eq!(std::fs::read_to_string(&file.path).unwrap().trim(), "192.0.2.1");

    // An existing list is only replaced on request.
    std::fs::write(&file.path, "192.0.2.7\nfe80::1\n").unwrap();
    for overwrite in [false, true] {
        screen.click("\u{1F4BE}");
        screen.write(3, "");
        screen.click("Save");
        assert!(screen.shows("Enter a filename"));
        screen.write(3, &file.name);
        screen.click("Save");
        assert!(screen.shows("already exists."));
        assert!(std::fs::read_to_string(&file.path).unwrap().starts_with("192.0.2.7"));
        if overwrite {
            screen.click("Overwrite");
            assert_eq!(std::fs::read_to_string(&file.path).unwrap().trim(), "192.0.2.1");
        } else {
            screen.write(3, "another.ips");
        }
        assert!(!screen.shows("already exists."));
    }

    std::fs::write(&file.path, "192.0.2.7\nfe80::1\n").unwrap();
    screen.click("\u{1F4C1}");
    assert!(screen.shows("Open:"));
    screen.click("Cancel");
    assert!(!screen.shows("Open:"));
    screen.click("\u{1F4C1}");
    screen.write(3, &file.name);
    screen.press_enter();
    assert_eq!(started(&mut screen), ["192.0.2.7 ICMP"]);
    // The bad line gets a window that stays until it is closed.
    assert!(screen.shows("1 entry could not be added:") && screen.shows("fe80::1: "));
    screen.click("OK");
    assert!(!screen.shows("could not be added"));
}

const GREEN: egui::Color32 = egui::Color32::from_rgb(60, 170, 60);
const RED: egui::Color32 = egui::Color32::from_rgb(210, 60, 60);
const AMBER: egui::Color32 = egui::Color32::from_rgb(200, 160, 40);
const RTT: Duration = Duration::from_millis(12);

/// The list with one pinger that got these results.
fn list_with(method: PingMethod, results: &[PingResult], cert: Option<CertReport>) -> (Screen, PingKey) {
    let screen = Screen::new(test_app());
    let key = method.key(ip("192.0.2.1"), 0);
    screen.app.ping.state.ensure_target(key.target, 0, method, None, None);
    if let Some(cert) = cert {
        screen.app.ping.state.record_certificate(&key, Arc::new(cert));
    }
    for result in results {
        screen.app.ping.state.record_result(&key, result.clone());
    }
    let mut screen = screen;
    screen.draw();
    (screen, key)
}

fn rejected() -> PingResult {
    PingResult::Rejected { short: "refused (RST)".to_owned(), detail: "port 9 is closed".to_owned() }
}

#[test]
fn every_result_has_its_color_and_explanation() {
    let tcp = || PingMethod::Tcp { port: 9 };
    for (result, text, color, tooltip) in [
        (PingResult::Success(RTT), "12.0ms", GREEN, None),
        (PingResult::Timeout, "timeout", RED, Some("No reply within the timeout")),
        (PingResult::Silent, "no reply", AMBER, Some("open or")),
        (rejected(), "refused (RST)", RED, Some("port 9 is closed")),
        (PingResult::Error("no socket".to_owned()), "error", RED, Some("no socket")),
    ] {
        let (mut screen, _) = list_with(tcp(), &[result], None);
        assert_eq!(screen.color(text), color, "{text}");
        if let Some(tooltip) = tooltip {
            assert!(!screen.shows(tooltip));
            screen.point_at(text);
            assert!(screen.shows(tooltip), "{text}: {:?}", screen.texts());
        }
    }
}

#[test]
fn the_average_sums_up_the_window_and_lists_it_on_hover() {
    let tcp = || PingMethod::Tcp { port: 9 };
    for (results, badge) in [
        (
            vec![PingResult::Success(Duration::from_millis(10)), PingResult::Success(Duration::from_millis(30))],
            "20.0ms",
        ),
        (vec![PingResult::Silent, PingResult::Silent], "no reply"),
        (vec![PingResult::Timeout, rejected()], "rejected"),
        (vec![PingResult::Timeout, PingResult::Error("x".to_owned())], "no response"),
    ] {
        let (screen, _) = list_with(tcp(), &results, None);
        let badges = screen.texts().iter().filter(|(t, c)| t == badge && *c == egui::Color32::WHITE).count();
        assert_eq!(badges, 1, "{badge}: {:?}", screen.texts());
    }
    // One answer is enough for an average.
    let (mut screen, _) = list_with(tcp(), &[PingResult::Success(RTT), rejected()], None);
    assert_eq!(screen.color("12.0ms"), egui::Color32::WHITE);
    screen.point_at("12.0ms");
    assert!(screen.shows("Last 2 ping(s), newest first:") && screen.shows("port 9 is closed"));
}

const DAY: i64 = 24 * 60 * 60;

/// Expires in half a day more than `days`.
fn cert(fingerprint: &str, days: i64, problems: &[Problem]) -> CertReport {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    CertReport {
        fingerprint: fingerprint.to_owned(),
        subject: "CN=www.example.com".to_owned(),
        issuer: "CN=Test CA".to_owned(),
        names: (1..=7).map(|n| format!("host{n}.example.com")).collect(),
        not_before: now - 300 * DAY,
        not_after: now + days * DAY + DAY / 2,
        problems: problems.to_vec(),
        ..CertReport::default()
    }
}

fn https() -> PingMethod {
    PingMethod::Http { port: 443, request: Arc::new(HttpRequest::new("", "", true).unwrap()) }
}

fn status(code: u16) -> PingResult {
    PingResult::HttpStatus { rtt: RTT, code, line: format!("HTTP/1.1 {code} Because") }
}

/// Red only without a status code, amber for a certificate that needs a
/// look, green if all is fine.
#[test]
fn ssl_results_have_the_agreed_colors() {
    for (result, cert, text, color, verdict, verdict_color) in [
        (status(200), cert("aa", 60, &[]), "200", GREEN, "SSL: valid, 60 days left", GREEN),
        (status(503), cert("aa", 60, &[]), "503", GREEN, "SSL: valid", GREEN),
        (status(200), cert("aa", 5, &[]), "200", AMBER, "SSL: valid, 5 days left", AMBER),
        (
            status(200),
            cert("aa", 60, &[Problem::SelfSigned, Problem::WrongName]),
            "200",
            AMBER,
            "SSL: self-signed, wrong name",
            AMBER,
        ),
        (PingResult::Timeout, cert("aa", 60, &[Problem::Expired]), "none", RED, "SSL: expired", AMBER),
    ] {
        let (mut screen, _) = list_with(https(), &[result], Some(cert));
        assert_eq!(screen.color(&format!("\u{b7} {text}")), color, "{verdict}");
        assert_eq!(screen.color(verdict), verdict_color, "{verdict}");
        // All details on hover.
        screen.point_at(verdict);
        assert!(screen.shows("CN=Test CA") && screen.shows("host5.example.com and 2 more"));
    }
    let (mut screen, _) = list_with(https(), &[status(200)], Some(cert("aa", 5, &[])));
    screen.point_at("SSL: ");
    assert!(screen.shows("Issued by an authority this computer trusts") && screen.shows("Expires soon"));
    let (mut screen, _) = list_with(https(), &[status(200)], Some(cert("aa", 60, &[Problem::Expired])));
    screen.point_at("SSL: ");
    assert!(screen.shows("The certificate's validity period is over") && !screen.shows("this computer trusts"));
    screen.point_at("\u{b7} 200");
    assert!(screen.shows("HTTP/1.1 200 Because\nSSL certificate: expired"));
}

#[test]
fn the_http_history_shows_codes_and_certificates() {
    let results = [status(200), status(200), status(503), rejected()];
    let (mut screen, key) = list_with(https(), &results, Some(cert("AA:AA:AA:AA:AA", 60, &[])));
    let renewed = cert("BB:BB:BB:BB:BB", 90, &[Problem::UnknownIssuer]);
    screen.app.ping.state.record_certificate(&key, Arc::new(renewed));
    screen.draw();
    screen.click("History (2 codes, 2 certificates)");
    assert!(screen.shows("4 requests, 3 answered, 1 without a status code"));
    assert!(screen.shows("Timeline, newest first") && screen.shows("Reason"));
    assert_eq!(screen.color("503"), GREEN);
    screen.click("SSL certificates (2)");
    assert!(!screen.shows("Reason") && screen.shows("Issued to"));
    // The history is newest first, the outcomes are in order of appearance.
    assert!(screen.shows("AA:AA:AA:AA\u{2026}") && screen.shows("BB:BB:BB:BB\u{2026}"));
    assert_eq!(screen.color("unknown issuer"), AMBER);
    screen.click("HTTP codes (2)");
    assert!(screen.shows("Reason"));
    // The same button closes it.
    screen.click("History (2 codes, 2 certificates)");
    assert!(!screen.shows("Timeline"));
    // A deleted pinger takes its window along.
    screen.click("History (2 codes, 2 certificates)");
    screen.app.ping.state.remove(&key);
    screen.draw();
    assert!(!screen.shows("Timeline") && screen.app.ping.history_open.is_empty());
}

fn reply(code: u16, records: &[&str], copies: u32, details: bool) -> DnsReply {
    let records: Vec<String> = records.iter().map(|r| r.to_string()).collect();
    let details = details.then(|| DnsAnswer {
        response_code: "NOERROR".to_owned(),
        flags: ResponseFlags {
            authoritative: false,
            truncated: false,
            recursion_available: true,
            authenticated_data: false,
            checking_disabled: false,
        },
        message_size: 61,
        retried_over_tcp: false,
        answers: records.clone(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    });
    DnsReply { rtt: RTT, copies, content: AnswerContent { code, records }, details }
}

fn dns() -> PingMethod {
    let query = DnsPingQuery::new("example.com", RecordType::A, false).unwrap();
    PingMethod::Dns { port: 53, query: Arc::new(query) }
}

#[test]
fn contradicting_dns_answers_stand_out() {
    let replies = vec![reply(0, &["192.0.2.80"], 2, true), reply(3, &[], 1, false)];
    let (mut screen, _) = list_with(dns(), &[PingResult::Dns(Arc::new(replies))], None);
    assert_eq!(screen.color("NOERROR/NXDOMAIN"), GREEN);
    assert!(screen.shows("192.0.2.80 | no records"), "{:?}", screen.texts());
    assert_eq!(screen.color("2 different answers"), AMBER);
    screen.point_at("NOERROR/NXDOMAIN");
    for text in ["(received 2 times)", "61 bytes", "status: NXDOMAIN", "could not be decoded"] {
        assert!(screen.shows(text), "{text}: {:?}", screen.texts());
    }
}

#[test]
fn the_dns_history_shows_answers_and_outages() {
    let answer = |r: &str| PingResult::Dns(Arc::new(vec![reply(0, &[r], 1, true)]));
    let results = [answer("192.0.2.80"), answer("192.0.2.81"), PingResult::Timeout];
    let (mut screen, _) = list_with(dns(), &results, None);
    // Without an answer there is no code: "timeout · none".
    assert_eq!(screen.color("\u{b7} none"), RED);
    screen.click("History (2 answers)");
    assert!(screen.shows("3 queries, 2 answered, 1 without a DNS response"), "{:?}", screen.texts());
    for text in ["192.0.2.80", "192.0.2.81"] {
        let lines = screen.texts().iter().filter(|(t, _)| t == text).count();
        assert_eq!(lines, 2, "{text} once as a result and once in the timeline");
    }
    assert_eq!(screen.color("timeout"), RED);
}

#[test]
fn a_failed_lookup_does_not_interrupt_typing_a_file_name() {
    let mut screen = Screen::new(test_app());
    screen.write(0, "slow.example");
    screen.press_enter();
    let Ok(DnsCommand::Resolve { respond_to, .. }) = screen.lookups.try_recv() else { panic!("no lookup") };
    screen.click("\u{1F4BE}");
    screen.type_text("my");
    assert!(respond_to.send(Err("no answer".to_owned())).is_ok());
    screen.draw();
    screen.type_text("list");
    assert_eq!(screen.app.ping.lists.dialog.save_name(), Some("mylist"));
}

/// The list is narrower than the window.
#[test]
fn the_mouse_wheel_scrolls_the_list_wherever_it_points_below_the_form() {
    let mut screen = Screen::new(test_app());
    for n in 1..100 {
        screen.app.ping.state.ensure_target(ip(&format!("192.0.2.{n}")), 0, PingMethod::Tcp { port: 22 }, None, None);
    }
    screen.draw();
    let first_row = |screen: &Screen| screen.texts().iter().any(|(text, _)| text == "192.0.2.1");
    assert!(first_row(&screen));
    screen.scroll_down_at(1500.0, 900.0);
    assert!(!first_row(&screen), "not scrolled");
}

#[test]
fn all_pingers_are_stopped_resumed_and_deleted_at_once() {
    let mut screen = Screen::new(test_app());
    assert!(["Stop all", "Resume all", "Delete all"].iter().all(|button| !screen.enabled(button)));
    let state = screen.app.ping.state.clone();
    let methods = [PingMethod::Tcp { port: 1 }, PingMethod::Tcp { port: 2 }, PingMethod::Tcp { port: 3 }];
    for method in &methods {
        state.ensure_target(ip("192.0.2.1"), 0, method.clone(), Some(7), None);
    }
    let keys = methods.map(|method| method.key(ip("192.0.2.1"), 0));
    state.set_running(&keys[2], false);
    screen.draw();

    let sent = |screen: &mut Screen| {
        std::iter::from_fn(|| screen.pings.try_recv().ok())
            .map(|command| match command {
                WorkerCommand::Start(r) => {
                    assert_eq!(r.count, Some(7));
                    format!("start {}", r.method.label())
                }
                WorkerCommand::Stop(key) => format!("stop {}", key.port),
                WorkerCommand::Delete(key) => format!("delete {}", key.port),
            })
            .collect::<Vec<_>>()
    };
    screen.click("Stop all");
    assert_eq!(sent(&mut screen), ["stop 1", "stop 2"]);
    screen.click("Resume all");
    assert_eq!(sent(&mut screen), ["start TCP/3"]);

    screen.click("Delete all");
    assert!(screen.shows("Delete all 3 with their results?"));
    screen.click("Cancel");
    assert!(sent(&mut screen).is_empty());
    screen.click("Delete all");
    screen.click("Yes, delete");
    assert_eq!(sent(&mut screen), ["delete 1", "delete 2", "delete 3"]);
    assert!(screen.enabled("Delete all"));
}

//! Windows-only: the domains that a name without a dot is completed with.
//!
//! `hickory_resolver` has them in its system configuration, too, but always
//! finds none (its `ipconfig` asks the registry for a value that is named like
//! the whole path), and doesn't know those of the network adapters.

use hickory_resolver::proto::rr::Name;

/// In the order Windows tries them: a search list replaces everything else.
/// Without one, they are the domain of this computer and then those of its
/// network adapters, which usually come from the router by DHCP.
fn in_order(search_list: Option<String>, computer: Option<String>, adapters: Vec<String>) -> Vec<Name> {
    let parse = |text: &str| -> Vec<Name> {
        let domains = text.split([',', ';', ' ']).map(|domain| domain.trim().trim_matches('.'));
        domains.filter(|domain| !domain.is_empty()).filter_map(|domain| Name::from_utf8(domain).ok()).collect()
    };
    let search_list = search_list.as_deref().map(parse).unwrap_or_default();
    if !search_list.is_empty() {
        return search_list;
    }
    computer.iter().chain(&adapters).flat_map(|domain| parse(domain)).collect()
}

#[cfg(windows)]
pub fn read() -> Vec<Name> {
    const SETTINGS: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    // Set by an administrator for the whole network.
    const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
    let search_list = [POLICY, SETTINGS].iter().find_map(|key| registry_text(key, "SearchList"));
    in_order(search_list, registry_text(SETTINGS, "Domain"), of_adapters())
}

/// A text value below HKEY_LOCAL_MACHINE, `None` if it is missing or empty.
#[cfg(windows)]
fn registry_text(key: &str, name: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};

    let wide = |text: &str| text.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (key, name) = (wide(key), wide(name));
    let mut text = vec![0u16; 4096];
    let mut size = (text.len() * 2) as u32;
    // SAFETY: both names end with a zero, and `size` is the size of `text` in
    // bytes.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            text.as_mut_ptr().cast(),
            &mut size,
        )
    };
    let text = text.split(|unit| *unit == 0).next().filter(|_| result == ERROR_SUCCESS)?;
    Some(String::from_utf16_lossy(text)).filter(|text| !text.trim().is_empty())
}

/// The DNS suffixes of the connected network adapters, the preferred adapter
/// first.
#[cfg(windows)]
fn of_adapters() -> Vec<String> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    const FLAGS: u32 = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024;
    // The list can get longer between two calls.
    for _ in 0..5 {
        // Numbers of 64 bits, for the alignment.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let first: *mut IP_ADAPTER_ADDRESSES_LH = buffer.as_mut_ptr().cast();
        // SAFETY: `buffer` has at least `size` bytes.
        match unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), FLAGS, std::ptr::null(), first, &mut size) } {
            ERROR_SUCCESS => {}
            ERROR_BUFFER_OVERFLOW => continue,
            _ => return Vec::new(),
        }
        let mut found = Vec::new();
        let mut next = first;
        // SAFETY: Windows has filled `buffer` with a list whose last entry has
        // no next one, and whose texts end with a zero.
        while let Some(adapter) = unsafe { next.as_ref() } {
            next = adapter.Next;
            if adapter.OperStatus != IfOperStatusUp || adapter.DnsSuffix.is_null() {
                continue;
            }
            let suffix = unsafe {
                let length = (0..).take_while(|at| *adapter.DnsSuffix.add(*at) != 0).count();
                String::from_utf16_lossy(std::slice::from_raw_parts(adapter.DnsSuffix, length))
            };
            found.push((adapter.Ipv4Metric.min(adapter.Ipv6Metric), suffix));
        }
        found.sort_by_key(|(metric, _)| *metric);
        return found.into_iter().map(|(_, suffix)| suffix).collect();
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_search_list_replaces_the_other_domains() {
        let names = |list: Option<&str>, computer: Option<&str>, adapters: &[&str]| {
            let adapters = adapters.iter().map(|d| (*d).to_owned()).collect();
            let found = in_order(list.map(Into::into), computer.map(Into::into), adapters);
            found.iter().map(Name::to_ascii).collect::<Vec<_>>()
        };
        let adapters = ["home.example", "", "vpn.example"];
        assert_eq!(names(Some("a.example, b.example."), Some("corp.example"), &adapters), ["a.example", "b.example"]);
        assert_eq!(names(None, Some("corp.example"), &adapters), ["corp.example", "home.example", "vpn.example"]);
        assert_eq!(names(Some(" , "), None, &adapters), ["home.example", "vpn.example"]);
        assert!(names(None, None, &[]).is_empty());
    }

    /// Every Windows has this one.
    #[cfg(windows)]
    #[test]
    fn texts_are_read_from_the_registry() {
        let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        assert!(registry_text(key, "ProductName").is_some_and(|name| name.contains("Windows")));
        assert_eq!(registry_text(key, "No such value"), None);
        // Only that it doesn't fail, as the computers differ.
        println!("{:?} {:?}", read(), of_adapters());
    }
}

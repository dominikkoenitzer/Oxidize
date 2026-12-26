//! Whether a path reaches this machine's own disk through an administrative
//! share. Pure: the machine's name and addresses are passed in.

use std::net::IpAddr;

/// `\\host\x$\...` with `host` this machine, or a drive's or `ADMIN$` share on
/// any host, however the path is spelled: forward slashes, any case, empty or
/// `.` parts, a trailing dot or blank, `\\?\UNC\`, `\\.\UNC\` or `\??\UNC\`, with any
/// number of `Global` parts before the `UNC`, a redirector's `;` part after it,
/// or `..` parts where Windows reads them.
pub(crate) fn is_admin_share(path: &str, computer: &str, own: &[IpAddr]) -> bool {
    let s = path.to_lowercase().replace('/', "\\");
    let device = [r"\\?\", r"\\.\", r"\??\"]
        .iter()
        .any(|prefix| s.starts_with(prefix));
    if !device && !s.starts_with(r"\\") {
        return false;
    }
    // Windows drops empty and `.` parts and a part's trailing dots and blanks
    // before it reads the path, so they are dropped here too.
    let parts: Vec<&str> = s
        .split('\\')
        .map(|p| p.trim_end_matches(['.', ' ']))
        .filter(|p| !p.is_empty())
        .collect();
    // Only the exact `\\?\` and `\??\` keep `..` as a name; elsewhere it takes the part before.
    let literal = path.starts_with(r"\\?\") || path.starts_with(r"\??\");
    let climbs = !literal && s.split('\\').any(|p| p.trim_end_matches(' ') == "..");
    let mut walked: Vec<&str> = Vec::new();
    for part in s.split('\\').map(|p| p.trim_end_matches(' ')) {
        if part == ".." {
            walked.pop();
        } else if !part.trim_end_matches('.').is_empty() {
            walked.push(part.trim_end_matches('.'));
        }
    }
    admin_parts(&parts, device, computer, own)
        || (climbs && admin_parts(&walked, device, computer, own))
}

/// `is_admin_share` for a path already cut into its parts.
fn admin_parts(parts: &[&str], device: bool, computer: &str, own: &[IpAddr]) -> bool {
    let mut rest = parts;
    if device {
        // `GLOBALROOT` reaches any device, the redirectors behind `UNC` among them.
        if parts.contains(&"globalroot") {
            return true;
        }
        // `Global` in a session's device folder and in `\GLOBAL??` leads back to `\GLOBAL??`.
        while let [first, tail @ ..] = rest {
            if matches!(*first, "?" | "??" | "global??" | "global") {
                rest = tail;
            } else {
                break;
            }
        }
        // A device path that is not `UNC` names no share.
        match rest {
            ["unc", tail @ ..] => rest = tail,
            _ => return false,
        }
    }
    // MUP hands a `;name` part to that redirector, and a mapped drive adds one more.
    while let [first, tail @ ..] = rest {
        if first.starts_with(';') {
            rest = tail;
        } else {
            break;
        }
    }
    let (host, share) = match rest {
        [host, share, ..] => (*host, *share),
        _ => return false,
    };
    let local = is_local_host(host, computer, own);
    // A drive's share and `ADMIN$` are refused on any host: this machine has more names than these.
    let drive = share
        .strip_suffix('$')
        .is_some_and(|d| d == "admin" || (d.len() == 1 && d.as_bytes()[0].is_ascii_alphabetic()));
    (local && share.ends_with('$')) || drive
}

/// Is `host` a name or address of this machine?
fn is_local_host(host: &str, computer: &str, own: &[IpAddr]) -> bool {
    let label = host.split('.').next().unwrap_or("");
    if host == "localhost"
        || host.starts_with("127.")
        || (!computer.is_empty() && label.eq_ignore_ascii_case(computer))
        // The NetBIOS name stops at 15 characters, the host's own name may not.
        || (computer.len() == 15 && label.starts_with(&computer.to_lowercase()))
    {
        return true;
    }
    // `fe80--1.ipv6-literal.net` is how a UNC path writes an IPv6 address.
    let literal = host
        .strip_suffix(".ipv6-literal.net")
        .map(|h| h.replace('-', ":").replace('s', "%"));
    let addr = literal.as_deref().unwrap_or(host);
    let addr = addr.split('%').next().unwrap_or(addr);
    let ip = match addr.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        Ok(ip) => ip,
        Err(_) => match ipv4_numeric(addr) {
            Some(v4) => IpAddr::V4(v4),
            None => return false,
        },
    };
    ip.is_loopback() || ip.is_unspecified() || own.contains(&ip)
}

/// An IPv4 address in the forms Windows also reads: one to four parts, each
/// decimal, octal with a leading `0` or hex with `0x` (`2130706433`, `0x7f.1`).
fn ipv4_numeric(s: &str) -> Option<std::net::Ipv4Addr> {
    let parts: Vec<u64> = s
        .split('.')
        .map(|p| {
            if let Some(hex) = p.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).ok()
            } else if p.len() > 1 && p.starts_with('0') {
                u64::from_str_radix(&p[1..], 8).ok()
            } else {
                p.parse().ok()
            }
        })
        .collect::<Option<_>>()?;
    let (last, lead) = parts.split_last()?;
    if lead.len() > 3 || lead.iter().any(|&p| p > 255) || *last >= 1 << (8 * (4 - lead.len())) {
        return None;
    }
    let n = lead
        .iter()
        .enumerate()
        .fold(*last, |n, (i, &p)| n | (p << (8 * (3 - i))));
    Some(std::net::Ipv4Addr::from(n as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PC: &str = "my-pc";

    fn own() -> Vec<IpAddr> {
        vec!["192.0.2.7".parse().unwrap(), "fe80::1".parse().unwrap()]
    }

    fn refused(p: &str) -> bool {
        is_admin_share(p, PC, &own())
    }

    #[test]
    fn every_spelling_of_this_machines_admin_share_is_refused() {
        for p in [
            r"\\localhost\\c$\Windows\x.dll",
            r"\\.\UNC\\localhost\c$\Windows\x",
            r"\\.\.\UNC\localhost\c$\Windows\x",
            r"\??\UNC\localhost\c$\Windows\x",
            r"\\.\UNC\localhost\c$\Windows\x.dll",
            r"\\?\UNC\localhost\c$\Windows\x.dll",
            r"\\?\GLOBALROOT\??\UNC\localhost\c$\Windows\x.dll",
            r"\\?\GLOBALROOT\Device\Mup\localhost\c$\Windows\x.dll",
            r"\\.\GLOBALROOT\Device\Mup\localhost\c$\Windows\x.dll",
            r"\??\GLOBALROOT\Device\Mup\localhost\c$\x",
            r"\\?\GLOBAL??\UNC\localhost\c$\Windows\x.dll",
            r"\\--ffff-7f00-1.ipv6-literal.net\print$\x.dll",
            r"\\--ffff-c000-207.ipv6-literal.net\print$\x.dll",
            r"\\2130706433\print$\x.dll",
            r"\\0x7f.1\print$\x.dll",
            r"\\0177.0.0.1\print$\x.dll",
            r"\\3221225991\print$\x.dll",
            "//localhost/c$/Windows/x.dll",
            r"//.\UNC/localhost/c$/Windows/x.dll",
            r"\\LOCALHOST\C$\WINDOWS\X.DLL",
            r"\\localhost.\c$\Windows\x.dll",
            r"\\localhost \c$\Windows\x.dll",
            r"\\localhost\c$.\Windows\x.dll",
            r"\\localhost\c$ \Windows\x.dll",
            r"\\localhost\.\c$\Windows\x.dll",
            r"\\127.0.0.1\c$\Windows\x.dll",
            r"\\127.1\c$\Windows\x.dll",
            r"\\MY-PC\d$\x",
            r"\\my-pc.corp.example.invalid\c$\Windows\x.dll",
            r"\\192.0.2.7\admin$\x.dll",
            r"\\fileserver.invalid\ADMIN$\x.dll",
            r"\\192.0.2.7\print$\x.dll",
            r"\\fe80--1.ipv6-literal.net\print$\x.dll",
            r"\\fe80--1s4.ipv6-literal.net\print$\x.dll",
            r"\\0--1.ipv6-literal.net\print$\x.dll",
            r"\\my-pc\print$\x.dll",
        ] {
            assert!(refused(p), "{p}");
        }
    }

    #[test]
    fn every_name_that_leads_back_to_the_device_folder_is_refused() {
        for p in [
            // `Global` in each session's device folder and in `\GLOBAL??` leads to `\GLOBAL??`.
            r"\\.\Global\UNC\localhost\c$\Windows\x.dll",
            r"\\?\Global\UNC\localhost\c$\Windows\x.dll",
            r"\??\Global\UNC\localhost\c$\Windows\x.dll",
            r"\\.\GLOBAL\UNC\localhost\c$\Windows\x.dll",
            r"\\?\gLoBaL\UNC\localhost\c$\Windows\x.dll",
            r"\\.\Global\Global\UNC\localhost\c$\Windows\x.dll",
            r"\\?\Global\global\GLOBAL\UNC\localhost\c$\Windows\x.dll",
            r"\\?\Global.\UNC\localhost\c$\Windows\x.dll",
            r"//./Global/UNC/localhost/c$/Windows/x.dll",
            r"\\?\Global\GLOBAL??\UNC\localhost\c$\Windows\x.dll",
            r"\\?\GLOBAL??\Global\UNC\localhost\c$\Windows\x.dll",
            r"\\.\Global\UNC\192.0.2.7\admin$\x.dll",
            r"\\.\Global\UNC\fileserver.invalid\c$\x.dll",
            // `GLOBALROOT` leads to the root, from where `\??`, `\DosDevices`, `\GLOBAL??`, a
            // session's device folder and the redirectors are all reached.
            r"\\?\Global\GLOBALROOT\Device\Mup\localhost\c$\x.dll",
            r"\\?\GLOBALROOT\DosDevices\UNC\localhost\c$\x.dll",
            r"\\?\GLOBALROOT\GLOBAL??\UNC\localhost\c$\x.dll",
            r"\\?\GLOBALROOT\GLOBAL??\Global\UNC\localhost\c$\x.dll",
            r"\\?\GLOBALROOT\Sessions\0\DosDevices\00000000-000003e7\Global\UNC\localhost\c$\x",
            r"\\?\GLOBALROOT\Device\LanmanRedirector\localhost\c$\x.dll",
        ] {
            assert!(refused(p), "{p}");
        }
        // A redirector named after the UNC point, as MUP reads it, and a mapped drive's part.
        for p in [
            r"\\;LanmanRedirector\localhost\c$\Windows\x.dll",
            r"\\?\UNC\;LanmanRedirector\localhost\c$\Windows\x.dll",
            r"\\.\Global\UNC\;LanmanRedirector\localhost\c$\Windows\x.dll",
            r"\\;LanmanRedirector\;Z:0000000000012345\localhost\c$\x.dll",
            r"\\;LanmanRedirector\fileserver.invalid\admin$\x.dll",
            r"\\;WebDavRedirector\localhost\print$\x.dll",
        ] {
            assert!(refused(p), "{p}");
        }
        // `..` is read where Windows reads it: in every form but the exact `\\?\` and `\??\`.
        for p in [
            r"\\.\UNC\localhost\x\..\c$\Windows\x.dll",
            r"\\.\x\..\UNC\localhost\c$\Windows\x.dll",
            "//?/UNC/localhost/x/../c$/Windows/x.dll",
            r"\\localhost\x\..\c$\Windows\x.dll",
        ] {
            assert!(refused(p), "{p}");
        }
        assert!(!refused(r"\\?\UNC\fileserver.invalid\apps\..\x.dll"));
        // A drive or a share on another host through `Global` is what it was before.
        assert!(!refused(r"\\.\Global\C:\Program Files\Example\x.dll"));
        assert!(!refused(r"\\?\Global\UNC\fileserver.invalid\apps\x.dll"));
    }

    #[test]
    fn a_real_share_still_passes() {
        for p in [
            r"\\fileserver.invalid\apps\x.dll",
            r"\\fileserver.invalid\apps$\x.dll",
            r"\\198.51.100.4\print$\x.dll",
            r"\\3325256708\print$\x.dll",
            r"\\fileserver2\print$\x.dll",
            r"\\0x7g\print$\x.dll",
            r"\\?\UNC\fileserver.invalid\apps\x.dll",
            r"\\.\UNC\fileserver.invalid\apps\x.dll",
            "//fileserver.invalid/apps/x.dll",
            r"\\fileserver.invalid\apps\c$\x.dll",
            r"\\localhost\apps\x.dll",
            r"C:\Program Files\Example\x.dll",
            r"\\?\C:\Program Files\Example\x.dll",
            r"\\.\C:\x.dll",
        ] {
            assert!(!refused(p), "{p}");
        }
    }

    #[test]
    fn a_share_on_another_machine_is_refused_only_for_drives_and_admin() {
        assert!(!is_admin_share(r"\\other\print$\x", PC, &own()));
        assert!(is_admin_share(r"\\other\c$\x", PC, &own()));
        assert!(!is_admin_share(r"\\192.0.2.7\print$\x", PC, &[]));
        let long = "workstation-0123";
        assert!(is_admin_share(
            r"\\workstation-0123\print$\x",
            &long[..15],
            &[]
        ));
        assert!(!is_admin_share(
            r"\\workstation-01\print$\x",
            "workstation-012",
            &[]
        ));
    }
}

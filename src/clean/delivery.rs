//! Where a policy puts the Delivery Optimization cache.

use crate::model::Hive;
use crate::registry;

/// What a policy says of the place of the cache.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Moved {
    /// No policy moves it.
    #[default]
    No,
    /// To what the value holds: a variable, a drive or a folder.
    To(String),
    /// A value is there, or cannot be ruled out, but not read.
    Unread,
}

const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization";
const CACHE_DRIVE: &str = "DOModifyCacheDrive";

/// What the policy of this PC says now.
pub fn moved() -> Moved {
    moved_by(Hive::LocalMachine, POLICY)
}

fn moved_by(hive: Hive, key: &str) -> Moved {
    if registry::value_absent(hive, key, CACHE_DRIVE) {
        return Moved::No;
    }
    registry::read_raw_now(hive, key, CACHE_DRIVE)
        .and_then(|raw| <String as winreg::types::FromRegValue>::from_reg_value(&raw))
        .map_or(Moved::Unread, Moved::To)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_is_read_as_text_or_said_to_be_unread() {
        let key = format!(r"Software\OxidizeCacheDriveTest{}", std::process::id());
        let read = || moved_by(Hive::CurrentUser, &key);
        assert_eq!(read(), Moved::No);
        let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        let (made, _) = hkcu.create_subkey(&key).unwrap();
        let none = read();
        made.set_value(CACHE_DRIVE, &r"D:\DOCache").unwrap();
        let text = read();
        made.set_value(CACHE_DRIVE, &7u32).unwrap();
        let number = read();
        hkcu.delete_subkey_all(&key).unwrap();
        assert_eq!(none, Moved::No);
        assert_eq!(text, Moved::To(r"D:\DOCache".into()));
        assert_eq!(number, Moved::Unread);
    }
}

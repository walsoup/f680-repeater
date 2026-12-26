//! inject.rs - PMK delivery backends (5G /dev/kmem or 2.4G iwpriv ApCliPMK).

use std::process::Command;

use crate::kmem::KmemDevice;

pub trait PmkInjector {
    fn mode_name(&self) -> &'static str;
    fn deliver_pmk(&self, pmk: &[u8; 32]) -> Result<(), String>;
}

impl PmkInjector for KmemDevice {
    fn mode_name(&self) -> &'static str {
        "kmem"
    }

    fn deliver_pmk(&self, pmk: &[u8; 32]) -> Result<(), String> {
        self.inject_pmk(pmk)
    }
}

/// 2.4 GHz MT7603E APCLI PMK injection through the driver's
/// `ApCliPMK` iwpriv handler (`iwpriv apclii0 set ApCliPMK=<64 hex>`).
pub struct IwprivPmkInjector {
    iface: String,
}

impl IwprivPmkInjector {
    pub fn new(iface: &str) -> Result<Self, String> {
        if iface.is_empty() || iface.chars().any(|c| c.is_whitespace()) {
            return Err(format!("Invalid interface name for iwpriv PMK injection: '{}'", iface));
        }
        Ok(Self {
            iface: iface.to_string(),
        })
    }
}

impl PmkInjector for IwprivPmkInjector {
    fn mode_name(&self) -> &'static str {
        "iwpriv"
    }

    fn deliver_pmk(&self, pmk: &[u8; 32]) -> Result<(), String> {
        use std::fmt::Write as _;

        let mut hex = String::with_capacity(64);
        for b in pmk {
            let _ = write!(&mut hex, "{:02x}", b);
        }
        let pmk_arg = format!("ApCliPMK={}", hex);

        eprintln!("[iwpriv] Running: iwpriv {} set ApCliPMK=<64 hex>", self.iface);
        let output = Command::new("iwpriv")
            .arg(&self.iface)
            .arg("set")
            .arg(&pmk_arg)
            .output()
            .map_err(|e| format!("Failed to execute iwpriv: {}", e))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stdout.trim().is_empty() {
            eprintln!("[iwpriv] stdout: {}", stdout.trim());
        }
        if !stderr.trim().is_empty() {
            eprintln!("[iwpriv] stderr: {}", stderr.trim());
        }

        if !output.status.success() {
            return Err(format!(
                "iwpriv {} set ApCliPMK failed with status {}",
                self.iface, output.status
            ));
        }

        eprintln!("[iwpriv] PMK submitted to {} via ApCliPMK", self.iface);
        Ok(())
    }
}

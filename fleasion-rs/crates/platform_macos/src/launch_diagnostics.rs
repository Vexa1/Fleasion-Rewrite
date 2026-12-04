//! Pre-launch trust record for the macOS Player
//!
//! Re-reads what the launch pass left on disk — every startup
//! `ClientSettings/ClientAppSettings.json` and every `ssl/cacert.pem` the Player
//! may read — so the log shows whether the flag and the CA were in place before
//! the first settings fetch

use std::fs;
use std::path::PathBuf;

use fleasion_core::flog;

use crate::cert_bundle;
use crate::client_settings;
use crate::patcher::RobloxPatcher;

/// Prefix on every line, so the record is one grep away in a launch log
const PREFIX: &str = "Pre-launch trust record";

/// One startup settings file the launch pass wrote
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsRecord {
    /// Path written by the patch pass
    pub path: PathBuf,
    /// Whether the file is on disk now
    pub exists: bool,
    /// Value of `DFFlagHttpUseEmbeddedCaCerts` read back from the file
    pub value: Option<String>,
    /// Whether that value is the forced `False`
    pub forced: bool,
}

/// One `ssl/cacert.pem` the Player may read
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleRecord {
    /// Bundle path
    pub path: PathBuf,
    /// Whether the proxy's CA block is in the file
    pub ca_present: bool,
    /// Bundle health label; `missing_bundle` covers an absent file
    pub health: &'static str,
    /// SHA-256 of the single Fleasion CA block found in the file
    pub fingerprint: Option<String>,
}

/// Everything Roblox will see before its first settings fetch
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchTrustRecord {
    /// Fingerprint of the CA the proxy signs with
    pub ca_fingerprint: Option<String>,
    /// Number of installs the patch pass managed
    pub installs: usize,
    /// Startup settings files and their flag values
    pub settings: Vec<SettingsRecord>,
    /// CA bundles and whether they carry our root
    pub bundles: Vec<BundleRecord>,
}

impl LaunchTrustRecord {
    /// Whether every written file carries the flag and the CA
    #[must_use]
    pub fn complete(&self) -> bool {
        self.installs > 0
            && !self.settings.is_empty()
            && !self.bundles.is_empty()
            && self
                .settings
                .iter()
                .all(|settings| settings.exists && settings.forced)
            && self.bundles.iter().all(|bundle| bundle.ca_present)
    }

    /// One line per file, then a summary line
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "{PREFIX}: {} install(s), CA SHA-256 {}",
            self.installs,
            self.ca_fingerprint.as_deref().unwrap_or("unknown")
        )];
        if self.installs == 0 {
            lines.push(format!(
                "{PREFIX}: no Roblox install was discovered, so nothing was written"
            ));
        }
        lines.extend(self.settings.iter().map(|settings| {
            format!(
                "{PREFIX}: settings {}: DFFlagHttpUseEmbeddedCaCerts={}, file {}, forced value {}",
                settings.path.display(),
                settings.value.as_deref().unwrap_or("absent"),
                if settings.exists {
                    "present"
                } else {
                    "missing"
                },
                if settings.forced {
                    "verified"
                } else {
                    "NOT applied"
                }
            )
        }));
        lines.extend(self.bundles.iter().map(|bundle| {
            format!(
                "{PREFIX}: bundle {}: Fleasion CA {}, {}, bundle fingerprint {}",
                bundle.path.display(),
                if bundle.ca_present {
                    "present"
                } else {
                    "MISSING"
                },
                bundle.health,
                bundle.fingerprint.as_deref().unwrap_or("none")
            )
        }));
        lines.push(format!(
            "{PREFIX}: {}",
            if self.complete() {
                "trust is in place before the first settings fetch"
            } else {
                "trust is NOT in place for every file Roblox reads"
            }
        ));
        lines
    }
}

/// Read the trust state the patcher leaves on disk, without changing anything
#[must_use]
pub fn record(patcher: &RobloxPatcher) -> LaunchTrustRecord {
    let ca_pem = patcher.ca_pem();
    LaunchTrustRecord {
        ca_fingerprint: patcher.ca_fingerprint(),
        installs: patcher.resource_dirs().len(),
        settings: patcher
            .settings_files()
            .into_iter()
            .map(|path| SettingsRecord {
                value: client_settings::flag_value(&path, client_settings::EMBEDDED_CA_FLAG),
                forced: client_settings::has_ca_flag(&path),
                exists: path.is_file(),
                path,
            })
            .collect(),
        bundles: patcher
            .cacert_paths()
            .into_iter()
            .map(|path| {
                let text = fs::read_to_string(&path).unwrap_or_default();
                let state = cert_bundle::bundle_state(&path, ca_pem).ok();
                BundleRecord {
                    ca_present: cert_bundle::contains_current_ca(&text, ca_pem),
                    health: state
                        .as_ref()
                        .map_or("unreadable", |state| state.health.reason()),
                    fingerprint: state.and_then(|state| state.current_fingerprint),
                    path,
                }
            })
            .collect(),
    }
}

/// Log the record, with the summary as a warning when trust is incomplete
pub fn log(patcher: &RobloxPatcher) {
    let record = record(patcher);
    let lines = record.lines();
    let Some((summary, details)) = lines.split_last() else {
        return;
    };
    for line in details {
        flog!(info, Cert, "{line}");
    }
    if record.complete() {
        flog!(info, Cert, "{summary}");
    } else {
        flog!(warn, Cert, "{summary}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::BackupStore;
    use fleasion_proxy::ca::CertificateAuthority;

    fn bundle_resources(root: &std::path::Path) -> PathBuf {
        root.join("Roblox.app").join("Contents").join("Resources")
    }

    fn ca_pem(root: &std::path::Path) -> String {
        let ca = CertificateAuthority::ensure(root.join("ca")).expect("ca");
        ca.certificate_pem().to_owned()
    }

    #[test]
    fn records_the_written_flag_and_the_bundle_fingerprint() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = bundle_resources(dir.path());
        std::fs::create_dir_all(resources.join("ssl")).expect("ssl");
        let pem = ca_pem(dir.path());
        std::fs::write(resources.join("ssl").join("cacert.pem"), &pem).expect("bundle");
        let backups = BackupStore::at(dir.path().join("backups"));
        client_settings::force_ca_flags(&resources, &backups).expect("settings");

        let patcher = RobloxPatcher::for_dirs(pem, vec![resources.clone()]);
        let record = record(&patcher);

        assert_eq!(record.installs, 1);
        assert_eq!(record.settings.len(), 2);
        for settings in &record.settings {
            assert!(settings.exists, "{}", settings.path.display());
            assert_eq!(settings.value.as_deref(), Some("False"));
            assert!(settings.forced);
            assert!(settings
                .path
                .to_string_lossy()
                .ends_with("ClientSettings/ClientAppSettings.json"));
        }
        assert_eq!(record.bundles.len(), 1);
        assert!(record.bundles[0].ca_present);
        assert_eq!(
            record.bundles[0].fingerprint, record.ca_fingerprint,
            "bundle must carry the proxy CA"
        );
        assert!(record.complete());

        let lines = record.lines().join("\n");
        assert!(
            lines.contains("DFFlagHttpUseEmbeddedCaCerts=False"),
            "{lines}"
        );
        assert!(lines.contains("Fleasion CA present"), "{lines}");
        assert!(lines.contains("trust is in place"), "{lines}");
    }

    #[test]
    fn reports_a_missing_flag_and_a_bundle_without_our_ca() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = bundle_resources(dir.path());
        std::fs::create_dir_all(resources.join("ssl")).expect("ssl");
        std::fs::write(
            resources.join("ssl").join("cacert.pem"),
            "-----BEGIN CERTIFICATE-----\nnotours\n-----END CERTIFICATE-----\n",
        )
        .expect("bundle");
        let pem = ca_pem(dir.path());
        let patcher = RobloxPatcher::for_dirs(pem, vec![resources.clone()]);
        let record = record(&patcher);

        assert!(!record.complete());
        assert!(record.settings.iter().all(|settings| !settings.exists));
        assert_eq!(record.settings[0].value, None);
        assert!(!record.bundles[0].ca_present);

        let lines = record.lines().join("\n");
        assert!(
            lines.contains("DFFlagHttpUseEmbeddedCaCerts=absent"),
            "{lines}"
        );
        assert!(lines.contains("Fleasion CA MISSING"), "{lines}");
        assert!(lines.contains("trust is NOT in place"), "{lines}");
    }
}

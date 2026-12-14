use crate::{CryptoError, DeviceFingerprint, HybridPublicKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub fingerprint: String,
    pub device_name: String,
    pub os_name: String,
    pub public_key: HybridPublicKey,
    pub paired_at_ms: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TrustDb {
    version: u32,
    devices: BTreeMap<String, TrustedDevice>,
}

#[derive(Debug)]
pub struct TrustedDeviceStore {
    path: Option<PathBuf>,
    db: TrustDb,
}

impl TrustedDeviceStore {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            db: TrustDb {
                version: 1,
                devices: BTreeMap::new(),
            },
        }
    }

    pub fn load_or_create(path: impl AsRef<Path>) -> Result<Self, CryptoError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            let raw = fs::read(&path)?;
            let db: TrustDb = serde_json::from_slice(&raw)?;
            Ok(Self {
                path: Some(path),
                db,
            })
        } else {
            Ok(Self {
                path: Some(path),
                db: TrustDb {
                    version: 1,
                    devices: BTreeMap::new(),
                },
            })
        }
    }

    pub fn pin_device(
        &mut self,
        device_name: impl Into<String>,
        os_name: impl Into<String>,
        public_key: HybridPublicKey,
        paired_at_ms: i64,
    ) -> Result<TrustedDevice, CryptoError> {
        let fp = public_key.fingerprint().to_hex();
        let entry = TrustedDevice {
            fingerprint: fp.clone(),
            device_name: device_name.into(),
            os_name: os_name.into(),
            public_key,
            paired_at_ms,
        };
        self.db.devices.insert(fp, entry.clone());
        self.flush()?;
        Ok(entry)
    }

    pub fn is_trusted(&self, fingerprint: &DeviceFingerprint) -> bool {
        self.db.devices.contains_key(&fingerprint.to_hex())
    }

    pub fn get_public_key(&self, fingerprint: &DeviceFingerprint) -> Option<&HybridPublicKey> {
        self.db
            .devices
            .get(&fingerprint.to_hex())
            .map(|d| &d.public_key)
    }

    pub fn list_devices(&self) -> Vec<TrustedDevice> {
        self.db.devices.values().cloned().collect()
    }

    pub fn revoke_device(&mut self, fingerprint_hex: &str) -> Result<bool, CryptoError> {
        let existed = self.db.devices.remove(fingerprint_hex).is_some();
        if existed {
            self.flush()?;
        }
        Ok(existed)
    }

    fn flush(&self) -> Result<(), CryptoError> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(&self.db)?;
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HybridIdentity;

    #[test]
    fn trusted_device_store_pin_reload_and_revoke() {
        let dir = std::env::temp_dir().join(format!("coval-trust-test-{}", std::process::id()));
        let db_path = dir.join("trust.json");
        let _ = fs::remove_dir_all(&dir);

        let id = HybridIdentity::generate().unwrap();
        let fp = id.fingerprint();
        {
            let mut store = TrustedDeviceStore::load_or_create(&db_path).unwrap();
            assert!(!store.is_trusted(&fp));
            store
                .pin_device("Pixel 9", "Android 15", id.public_key().clone(), 1_700_000_000)
                .unwrap();
            assert!(store.is_trusted(&fp));
        }

        let mut reloaded = TrustedDeviceStore::load_or_create(&db_path).unwrap();
        assert!(reloaded.is_trusted(&fp));
        assert_eq!(reloaded.list_devices().len(), 1);
        assert_eq!(reloaded.get_public_key(&fp).unwrap(), id.public_key());

        assert!(reloaded.revoke_device(&fp.to_hex()).unwrap());
        assert!(!reloaded.is_trusted(&fp));
        let _ = fs::remove_dir_all(&dir);
    }
}

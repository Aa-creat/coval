use crate::backend::VfsBackend;
use crate::webdav::LoopbackWebDavServer;
use crate::VfsError;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountBackendKind {
    WinFsp,
    LoopbackWebDav,
    InAppOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountStatus {
    pub active: bool,
    pub backend: MountBackendKind,
    pub drive_letter: String,
    pub mount_point: String,
    pub webdav_url: Option<String>,
    pub winfsp_runtime_detected: bool,
    pub fallback_reason: Option<String>,
}

/// User-mode WinFsp (`P:\`) adapter interface. Detects whether the signed WinFsp runtime
/// is installed on Windows without requiring custom `.sys` kernel drivers or breaking
/// compilation on machines without the WinFsp SDK.
#[derive(Clone, Debug)]
pub struct WinFspAdapter {
    pub drive_letter: char,
    pub volume_label: String,
}

impl Default for WinFspAdapter {
    fn default() -> Self {
        Self {
            drive_letter: 'P',
            volume_label: "Coval Phone".to_string(),
        }
    }
}

impl WinFspAdapter {
    pub fn planned_mount_point(&self) -> String {
        format!("{}:\\", self.drive_letter.to_ascii_uppercase())
    }

    pub fn is_runtime_installed(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            let candidates = [
                r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll",
                r"C:\Program Files\WinFsp\bin\winfsp-x64.dll",
                r"C:\Program Files (x86)\WinFsp\bin\winfsp-a64.dll",
            ];
            candidates.iter().any(|p| Path::new(p).exists())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = Path::new("");
            false
        }
    }
}

/// Orchestrates Coval's two-track drive mount strategy:
/// 1) WinFsp (`P:\`) priority when installed and requested;
/// 2) Automatic zero-driver fallback to authenticated loopback WebDAV + in-app explorer.
pub struct MountOrchestrator {
    vfs: Arc<dyn VfsBackend>,
    winfsp: WinFspAdapter,
    webdav: Option<LoopbackWebDavServer>,
    status: MountStatus,
}

impl MountOrchestrator {
    pub fn new(vfs: Arc<dyn VfsBackend>) -> Self {
        let winfsp = WinFspAdapter::default();
        let detected = winfsp.is_runtime_installed();
        Self {
            vfs,
            winfsp: winfsp.clone(),
            webdav: None,
            status: MountStatus {
                active: false,
                backend: if detected {
                    MountBackendKind::WinFsp
                } else {
                    MountBackendKind::InAppOnly
                },
                drive_letter: format!("{}:", winfsp.drive_letter),
                mount_point: winfsp.planned_mount_point(),
                webdav_url: None,
                winfsp_runtime_detected: detected,
                fallback_reason: if detected {
                    None
                } else {
                    Some("WinFsp runtime not installed; ready for zero-driver loopback WebDAV fallback".into())
                },
            },
        }
    }

    pub fn vfs(&self) -> Arc<dyn VfsBackend> {
        Arc::clone(&self.vfs)
    }

    pub fn status(&self) -> MountStatus {
        self.status.clone()
    }

    pub async fn mount_auto(&mut self, prefer_winfsp: bool) -> Result<MountStatus, VfsError> {
        self.unmount();

        let winfsp_available = self.winfsp.is_runtime_installed();
        let mut token_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut token_bytes);
        let token = hex::encode(token_bytes);

        let webdav = LoopbackWebDavServer::start(Arc::clone(&self.vfs), Some(token)).await?;
        let url = webdav.base_url();
        self.webdav = Some(webdav);

        if prefer_winfsp && winfsp_available {
            self.status = MountStatus {
                active: true,
                backend: MountBackendKind::WinFsp,
                drive_letter: format!("{}:", self.winfsp.drive_letter),
                mount_point: self.winfsp.planned_mount_point(),
                webdav_url: Some(url),
                winfsp_runtime_detected: true,
                fallback_reason: None,
            };
        } else {
            let reason = if !prefer_winfsp {
                "User selected loopback WebDAV zero-driver mount".to_string()
            } else {
                "WinFsp not detected; automatically mounted via zero-driver loopback WebDAV".to_string()
            };
            self.status = MountStatus {
                active: true,
                backend: MountBackendKind::LoopbackWebDav,
                drive_letter: format!("{}:", self.winfsp.drive_letter),
                mount_point: url.clone(),
                webdav_url: Some(url),
                winfsp_runtime_detected: winfsp_available,
                fallback_reason: Some(reason),
            };
        }

        Ok(self.status.clone())
    }

    pub fn unmount(&mut self) -> MountStatus {
        if let Some(server) = self.webdav.take() {
            server.shutdown();
        }
        self.status.active = false;
        self.status.webdav_url = None;
        self.status.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::LocalRootVfs;
    use std::fs;

    #[tokio::test]
    async fn orchestrator_falls_back_to_loopback_webdav_cleanly() {
        let root = std::env::temp_dir().join(format!("coval-mount-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let vfs = Arc::new(LocalRootVfs::new(&root).unwrap());
        let mut orch = MountOrchestrator::new(vfs);

        let st = orch.mount_auto(false).await.unwrap();
        assert!(st.active);
        assert_eq!(st.backend, MountBackendKind::LoopbackWebDav);
        assert!(st.webdav_url.as_deref().unwrap().starts_with("http://127.0.0.1:"));

        let stopped = orch.unmount();
        assert!(!stopped.active);
        let _ = fs::remove_dir_all(&root);
    }
}

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub const COVAL_BT_UUID_STR: &str = "b82ab3fc-1595-4f6a-80f0-fe094cc218f9";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum BtFrame {
    Beacon {
        #[serde(rename = "deviceName")]
        device_name: String,
        #[serde(rename = "osName")]
        os_name: String,
        fingerprint: String,
        ips: Vec<String>,
        #[serde(rename = "quicPort")]
        quic_port: u16,
    },
    Clipboard {
        text: String,
    },
    Heartbeat {
        ts: i64,
    },
}

#[derive(Clone, Debug)]
pub enum BtIncomingEvent {
    PeerBeacon {
        device_name: String,
        os_name: String,
        fingerprint: String,
        ips: Vec<String>,
        quic_port: u16,
    },
    ClipboardReceived(String),
}

pub struct BluetoothManager {
    connected: Arc<AtomicBool>,
    outgoing_tx: Arc<Mutex<Option<std::sync::mpsc::Sender<String>>>>,
}

impl BluetoothManager {
    pub fn start(
        local_beacon: BtFrame,
        event_tx: mpsc::UnboundedSender<BtIncomingEvent>,
    ) -> Self {
        let connected = Arc::new(AtomicBool::new(false));
        let outgoing_tx: Arc<Mutex<Option<std::sync::mpsc::Sender<String>>>> =
            Arc::new(Mutex::new(None));

        #[cfg(windows)]
        {
            let connected_bg = Arc::clone(&connected);
            let outgoing_bg = Arc::clone(&outgoing_tx);
            std::thread::Builder::new()
                .name("coval-bt-rfcomm".into())
                .spawn(move || {
                    win32_bt::run_bt_loop(local_beacon, event_tx, connected_bg, outgoing_bg);
                })
                .ok();
        }
        #[cfg(not(windows))]
        {
            let _ = (local_beacon, event_tx);
        }

        Self {
            connected,
            outgoing_tx,
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn send_clipboard(&self, text: &str) -> bool {
        let frame = BtFrame::Clipboard {
            text: text.to_string(),
        };
        let Ok(mut line) = serde_json::to_string(&frame) else {
            return false;
        };
        line.push('\n');
        if let Ok(guard) = self.outgoing_tx.lock() {
            if let Some(ref tx) = *guard {
                return tx.send(line).is_ok();
            }
        }
        false
    }
}

#[cfg(windows)]
mod win32_bt {
    use super::{BtFrame, BtIncomingEvent};
    use std::io::{BufRead, BufReader, Write};
    use std::mem::{size_of, zeroed};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc as std_mpsc, Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::mpsc;
    use windows_sys::Win32::Devices::Bluetooth::{
        BluetoothFindDeviceClose, BluetoothFindFirstDevice, BluetoothFindNextDevice,
        BLUETOOTH_DEVICE_INFO, BLUETOOTH_DEVICE_SEARCH_PARAMS,
    };
    use windows_sys::Win32::Networking::WinSock::{
        accept, bind, closesocket, connect, listen, recv, send, socket, WSAStartup,
        INVALID_SOCKET, SOCK_STREAM, SOCKET, SOCKET_ERROR, WSADATA,
    };

    const AF_BTH: u16 = 32;
    const BTHPROTO_RFCOMM: i32 = 3;
    const BT_PORT_ANY: u32 = 0xFFFF_FFFF;

    // GUID: b82ab3fc-1595-4f6a-80f0-fe094cc218f9
    const COVAL_SERVICE_GUID: windows_sys::core::GUID = windows_sys::core::GUID {
        data1: 0xb82a_b3fc,
        data2: 0x1595,
        data3: 0x4f6a,
        data4: [0x80, 0xf0, 0xfe, 0x09, 0x4c, 0xc2, 0x18, 0xf9],
    };

    #[repr(C, packed(1))]
    #[derive(Copy, Clone)]
    struct SockAddrBth {
        address_family: u16,
        bt_addr: u64,
        service_class_id: windows_sys::core::GUID,
        port: u32,
    }

    pub fn run_bt_loop(
        local_beacon: BtFrame,
        event_tx: mpsc::UnboundedSender<BtIncomingEvent>,
        connected: Arc<AtomicBool>,
        outgoing_tx: Arc<Mutex<Option<std_mpsc::Sender<String>>>>,
    ) {
        unsafe {
            let mut wsa: WSADATA = zeroed();
            if WSAStartup(0x0202, &mut wsa) != 0 {
                return;
            }
        }

        // Spawn RFCOMM server listener thread
        let beacon_srv = local_beacon.clone();
        let ev_srv = event_tx.clone();
        let conn_srv = Arc::clone(&connected);
        let out_srv = Arc::clone(&outgoing_tx);
        std::thread::Builder::new()
            .name("coval-bt-server".into())
            .spawn(move || {
                run_rfcomm_server(beacon_srv, ev_srv, conn_srv, out_srv);
            })
            .ok();

        // Periodically try connecting to paired/bonded Bluetooth devices
        loop {
            if !connected.load(Ordering::Relaxed) {
                let addrs = list_paired_bt_addresses();
                for bt_addr in addrs {
                    if let Some(sock) = try_connect_rfcomm(bt_addr) {
                        handle_rfcomm_socket(
                            sock,
                            &local_beacon,
                            &event_tx,
                            &connected,
                            &outgoing_tx,
                        );
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(6));
        }
    }

    fn run_rfcomm_server(
        local_beacon: BtFrame,
        event_tx: mpsc::UnboundedSender<BtIncomingEvent>,
        connected: Arc<AtomicBool>,
        outgoing_tx: Arc<Mutex<Option<std_mpsc::Sender<String>>>>,
    ) {
        let srv_sock = unsafe { socket(AF_BTH as i32, SOCK_STREAM as i32, BTHPROTO_RFCOMM) };
        if srv_sock == INVALID_SOCKET {
            return;
        }
        let mut addr = SockAddrBth {
            address_family: AF_BTH,
            bt_addr: 0,
            service_class_id: COVAL_SERVICE_GUID,
            port: BT_PORT_ANY,
        };
        let bind_res = unsafe {
            bind(
                srv_sock,
                (&mut addr as *mut SockAddrBth).cast(),
                size_of::<SockAddrBth>() as i32,
            )
        };
        if bind_res == SOCKET_ERROR || unsafe { listen(srv_sock, 4) } == SOCKET_ERROR {
            unsafe { closesocket(srv_sock) };
            return;
        }

        loop {
            let client = unsafe { accept(srv_sock, std::ptr::null_mut(), std::ptr::null_mut()) };
            if client != INVALID_SOCKET {
                handle_rfcomm_socket(
                    client,
                    &local_beacon,
                    &event_tx,
                    &connected,
                    &outgoing_tx,
                );
            } else {
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }

    fn list_paired_bt_addresses() -> Vec<u64> {
        let mut addrs = Vec::new();
        unsafe {
            let mut params: BLUETOOTH_DEVICE_SEARCH_PARAMS = zeroed();
            params.dwSize = size_of::<BLUETOOTH_DEVICE_SEARCH_PARAMS>() as u32;
            params.fReturnAuthenticated = 1;
            params.fReturnRemembered = 1;
            params.fReturnConnected = 1;
            params.fReturnUnknown = 0;
            params.fIssueInquiry = 0;
            params.cTimeoutMultiplier = 1;

            let mut info: BLUETOOTH_DEVICE_INFO = zeroed();
            info.dwSize = size_of::<BLUETOOTH_DEVICE_INFO>() as u32;

            let handle = BluetoothFindFirstDevice(&params, &mut info);
            if handle.is_null() || handle as isize == -1 {
                return addrs;
            }
            loop {
                addrs.push(info.Address.Anonymous.ullLong);
                if BluetoothFindNextDevice(handle, &mut info) == 0 {
                    break;
                }
            }
            BluetoothFindDeviceClose(handle);
        }
        addrs
    }

    fn try_connect_rfcomm(bt_addr: u64) -> Option<SOCKET> {
        let sock = unsafe { socket(AF_BTH as i32, SOCK_STREAM as i32, BTHPROTO_RFCOMM) };
        if sock == INVALID_SOCKET {
            return None;
        }
        let mut addr = SockAddrBth {
            address_family: AF_BTH,
            bt_addr,
            service_class_id: COVAL_SERVICE_GUID,
            port: 0,
        };
        let res = unsafe {
            connect(
                sock,
                (&mut addr as *mut SockAddrBth).cast(),
                size_of::<SockAddrBth>() as i32,
            )
        };
        if res == SOCKET_ERROR {
            unsafe { closesocket(sock) };
            None
        } else {
            Some(sock)
        }
    }

    struct BtSocketIo(SOCKET);
    impl std::io::Read for BtSocketIo {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = unsafe { recv(self.0, buf.as_mut_ptr(), buf.len() as i32, 0) };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }
    impl std::io::Write for BtSocketIo {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = unsafe { send(self.0, buf.as_ptr(), buf.len() as i32, 0) };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn handle_rfcomm_socket(
        sock: SOCKET,
        local_beacon: &BtFrame,
        event_tx: &mpsc::UnboundedSender<BtIncomingEvent>,
        connected: &Arc<AtomicBool>,
        outgoing_tx: &Arc<Mutex<Option<std_mpsc::Sender<String>>>>,
    ) {
        connected.store(true, Ordering::Relaxed);
        let (tx, rx) = std_mpsc::channel::<String>();
        if let Ok(mut g) = outgoing_tx.lock() {
            *g = Some(tx.clone());
        }

        if let Ok(mut line) = serde_json::to_string(local_beacon) {
            line.push('\n');
            let _ = tx.send(line);
        }

        let writer_handle = std::thread::spawn(move || {
            let mut io = BtSocketIo(sock);
            while let Ok(msg) = rx.recv() {
                if io.write_all(msg.as_bytes()).is_err() {
                    break;
                }
            }
        });

        let mut reader = BufReader::new(BtSocketIo(sock));
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 {
                break;
            }
            if let Ok(frame) = serde_json::from_str::<BtFrame>(line.trim()) {
                match frame {
                    BtFrame::Beacon {
                        device_name,
                        os_name,
                        fingerprint,
                        ips,
                        quic_port,
                    } => {
                        let _ = event_tx.send(BtIncomingEvent::PeerBeacon {
                            device_name,
                            os_name,
                            fingerprint,
                            ips,
                            quic_port,
                        });
                    }
                    BtFrame::Clipboard { text } => {
                        let _ = event_tx.send(BtIncomingEvent::ClipboardReceived(text));
                    }
                    BtFrame::Heartbeat { .. } => {}
                }
            }
            line.clear();
        }

        connected.store(false, Ordering::Relaxed);
        if let Ok(mut g) = outgoing_tx.lock() {
            *g = None;
        }
        unsafe { closesocket(sock) };
        let _ = writer_handle.join();
    }
}

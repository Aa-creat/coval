pub mod bluetooth;
pub mod commands;
pub mod net;
pub mod vfs_proxy;

use commands::CovalDesktopState;
use std::sync::Arc;
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager, WindowEvent,
};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = Arc::new(
        CovalDesktopState::bootstrap().expect("failed to initialize Coval desktop PQC state"),
    );

    let state_for_setup = Arc::clone(&state);
    tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            let state_bg = Arc::clone(&state_for_setup);
            tauri::async_runtime::spawn(async move {
                let _ = commands::start_lan_service_inner(&state_bg).await;
            });
            let show_item = MenuItem::with_id(app, "show", "打开 Coval", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

            TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Coval — 无特权优先跨端协作")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Keep daemon running cleanly in system tray when closing main window.
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_identity,
            commands::set_preferred_ip,
            commands::fix_firewall_rule,
            commands::get_status,
            commands::start_lan_service,
            commands::connect_peer,
            commands::approve_pairing,
            commands::reject_pairing,
            commands::pick_and_send_file,
            commands::list_peers,
            commands::list_trusted_devices,
            commands::send_clipboard,
            commands::toggle_clipboard_paused,
            commands::stage_share_hub_text,
            commands::send_file,
            commands::reply_notification,
            commands::dismiss_notification,
            commands::revoke_device,
            commands::simulate_tier_toggle,
            commands::vfs_list_dir,
            commands::vfs_create_dir,
            commands::vfs_read_text,
            commands::vfs_write_text,
            commands::vfs_delete,
            commands::vfs_toggle_mount,
            commands::toggle_screenshot_auto_sync,
            commands::send_sms,
            commands::copy_otp_code,
            commands::dismiss_call_alert,
            commands::simulate_incoming_call,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Coval desktop application");
}

pub mod commands;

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

    tauri::Builder::default()
        .manage(state)
        .setup(|app| {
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
            commands::get_status,
            commands::start_lan_service,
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running Coval desktop application");
}

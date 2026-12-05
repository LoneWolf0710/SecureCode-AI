use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;
use tauri::{Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

struct BackendState {
    child: Mutex<Option<Child>>,
}

fn find_free_port(preferred: Option<u16>) -> u16 {
    if let Some(p) = preferred {
        if TcpListener::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|addr| addr.port())
        .unwrap_or(18420)
}

fn is_port_listening(port: u16) -> bool {
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

fn resolve_release_backend(app: &tauri::AppHandle) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(res_dir) = app.path().resource_dir() {
        candidates.push(res_dir.join("resources").join("backend").join("securecode-backend.exe"));
        candidates.push(res_dir.join("backend").join("securecode-backend.exe"));
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            candidates.push(exe_dir.join("resources").join("backend").join("securecode-backend.exe"));
            candidates.push(exe_dir.join("backend").join("securecode-backend.exe"));
        }
    }
    candidates.into_iter().find(|p| p.exists())
}

fn spawn_backend(app: &tauri::AppHandle) -> (u16, Option<Child>) {
    if cfg!(debug_assertions) {
        let port = 8000;
        if is_port_listening(port) {
            return (port, None);
        }
        let project_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
        let py = project_root.join(".venv").join("Scripts").join("python.exe");
        let script = project_root.join("backend").join("desktop_server.py");
        if py.exists() && script.exists() {
            let mut cmd = Command::new(py);
            cmd.arg(script)
                .arg("--host")
                .arg("127.0.0.1")
                .arg("--port")
                .arg(port.to_string())
                .current_dir(project_root.join("backend"))
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(target_os = "windows")]
            cmd.creation_flags(CREATE_NO_WINDOW);
            if let Ok(child) = cmd.spawn() {
                return (port, Some(child));
            }
        }
        return (port, None);
    }

    let port = find_free_port(Some(18420));
    if let Some(backend_exe) = resolve_release_backend(app) {
        let mut cmd = Command::new(&backend_exe);
        cmd.arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg(port.to_string())
            .env("SECURECODE_DESKTOP", "1")
            .env("SECURECODE_PORT", port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(parent) = backend_exe.parent() {
            cmd.current_dir(parent);
        }
        #[cfg(target_os = "windows")]
        cmd.creation_flags(CREATE_NO_WINDOW);
        if let Ok(child) = cmd.spawn() {
            return (port, Some(child));
        }
    }
    (port, None)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(BackendState {
            child: Mutex::new(None),
        })
        .setup(|app| {
            let (port, child) = spawn_backend(app.handle());
            if let Some(c) = child {
                let state = app.state::<BackendState>();
                if let Ok(mut guard) = state.child.lock() {
                    *guard = Some(c);
                };
            }

            let init_script = format!(
                "window.__SECURECODE_API_BASE__ = 'http://127.0.0.1:{}';",
                port
            );

            // Replace/configure the main window with the injected backend URL
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.eval(&init_script);
            } else {
                let _ = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .title("SecureCode AI — Offline Security & Quality Console")
                    .inner_size(1380.0, 880.0)
                    .min_inner_size(1024.0, 680.0)
                    .initialization_script(&init_script)
                    .build()?;
            }

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building SecureCode AI desktop app");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let state = app_handle.state::<BackendState>();
            if let Ok(mut guard) = state.child.lock() {
                if let Some(mut child) = guard.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            };
        }
    });
}

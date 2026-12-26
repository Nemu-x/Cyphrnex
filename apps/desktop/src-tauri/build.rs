//! Lists the commands of the window. Without this list, any window could call any command.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let commands = tauri_build::AppManifest::new().commands(&[
        "state",
        "connect",
        "change",
        "request",
        "copy",
        "save_file",
        "open_web_vault",
        "describe",
        "watch",
        "quit",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(commands))?;
    Ok(())
}

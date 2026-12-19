//! Helper-process spawns: hidden from the GUI, never a flashing console window.

use std::process::Command;

/// Scrub inherited secrets from the child env and keep it hidden from the GUI.
pub fn hidden(cmd: &mut Command) {
    crate::vault::scrub_env(cmd);
    hide_window(cmd);
}

pub fn hide_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

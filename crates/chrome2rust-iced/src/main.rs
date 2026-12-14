#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod app;
mod message;
mod views;

use app::App;
use chrome2rust_core::logging::init_logging;
use chrome2rust_core::mode::OperatingMode;
use guap_gui_iced::run_iced_cockpit;
use guap_table::{GuapShellMode, TableProvidersWorkbenchHost, UiPolicyPosture};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchArgs {
    pub path: Option<PathBuf>,
    pub decrypt: bool,
    pub keys: Vec<String>,
    pub pick: bool,
    pub cockpit: bool,
    pub mode: OperatingMode,
}

pub fn parse_launch_args_from<I>(args: I) -> LaunchArgs
where
    I: IntoIterator<Item = String>,
{
    let mut out = LaunchArgs::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--decrypt" => out.decrypt = true,
            "--pick" | "--browse" => out.pick = true,
            "--cockpit" => out.cockpit = true,
            "--maintenance" => out.mode = OperatingMode::Admin,
            "--mode" => {
                if let Some(val) = iter.next()
                    && let Some(parsed) = OperatingMode::parse_str(&val)
                {
                    out.mode = parsed;
                }
            }
            "--key" => {
                if let Some(k) = iter.next() {
                    out.keys.push(k);
                }
            }
            "--help" | "-h" => {
                println!(
                    "chrome2rust-iced [PATH] [--pick] [--mode <forensics|admin>] [--maintenance] [--decrypt] [--key <PASSPHRASE_OR_HEX>] [--cockpit]\n\
                     Launch the cross-platform Iced desktop forensic console for chrome2rust (read-only Forensics mode by default)."
                );
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other if other.starts_with("--mode=") => {
                if let Some(val) = other.strip_prefix("--mode=")
                    && let Some(parsed) = OperatingMode::parse_str(val)
                {
                    out.mode = parsed;
                }
            }
            other if !other.starts_with('-') && out.path.is_none() => {
                out.path = Some(PathBuf::from(other));
            }
            _ => {}
        }
    }
    out
}

const APP_ICON_RGBA: &[u8] = include_bytes!("../assets/icon_32x32.rgba");

fn build_cockpit_host(target_path: Option<PathBuf>) -> TableProvidersWorkbenchHost {
    let providers = chrome2rust_forensics::providers::build_browser_tool_providers(target_path.as_deref());
    TableProvidersWorkbenchHost::new(
        "chrome2rust",
        "chrome2rust — Multi-Browser Forensics Console",
        UiPolicyPosture::ReadOnlyOnly,
        providers,
    )
}

fn main() -> iced::Result {
    let _ = init_logging("warn", None);
    let mut launch = parse_launch_args_from(std::env::args().skip(1));
    if launch.pick && launch.path.is_none() {
        launch.path = rfd::FileDialog::new()
            .set_title("Select Chrome User Data, Profile, or Cache Folder")
            .pick_folder();
    }
    if launch.cockpit {
        let host = build_cockpit_host(launch.path.clone());
        return run_iced_cockpit(
            host,
            GuapShellMode::StandaloneSuite,
            "chrome2rust — Multi-Browser Forensics Console",
        );
    }
    let icon = iced::window::icon::from_rgba(APP_ICON_RGBA.to_vec(), 32, 32).ok();

    iced::application(move || App::new(launch.clone()), App::update, App::view)
        .title(App::title)
        .theme(App::theme)
        .subscription(App::subscription)
        .window(iced::window::Settings {
            size: iced::Size::new(1380.0, 840.0),
            min_size: Some(iced::Size::new(920.0, 560.0)),
            position: iced::window::Position::Centered,
            icon,
            ..Default::default()
        })
        .run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use guap_gui_iced::{CockpitMessage, IcedCockpitApp};
    use guap_table::GuapShellAction;

    #[test]
    fn parses_launch_args_with_path_decrypt_keys_and_pick() {
        let parsed = parse_launch_args_from(
            [
                "/tmp/chrome_profile",
                "--decrypt",
                "--key",
                "peanuts",
                "--pick",
                "--cockpit",
            ]
            .into_iter()
            .map(str::to_string),
        );
        assert_eq!(parsed.path, Some(PathBuf::from("/tmp/chrome_profile")));
        assert!(parsed.decrypt);
        assert!(parsed.pick);
        assert!(parsed.cockpit);
        assert_eq!(parsed.keys, vec!["peanuts"]);
    }

    #[test]
    fn standalone_cockpit_locks_readonly_and_disables_ai_drawer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let host = build_cockpit_host(Some(dir.path().to_path_buf()));
        assert_eq!(host.providers().len(), 21);
        let mut app = IcedCockpitApp::new(host, GuapShellMode::StandaloneSuite);

        assert!(!app.state().ai_drawer_open);
        assert!(app.state().locked_readonly);
        assert_eq!(app.state().effective_policy(), UiPolicyPosture::ReadOnlyOnly);

        let _ = app.update(CockpitMessage::Action(GuapShellAction::ToggleAiApprovalDrawer));
        assert!(!app.state().ai_drawer_open);

        let _ = app.update(CockpitMessage::Action(GuapShellAction::SetPolicyPosture(
            UiPolicyPosture::AllowMutating,
        )));
        assert_eq!(app.state().effective_policy(), UiPolicyPosture::ReadOnlyOnly);
    }
}

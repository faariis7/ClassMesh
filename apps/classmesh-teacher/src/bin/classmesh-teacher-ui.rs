use std::ffi::OsString;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchAction {
    Ui,
    Offline,
    OfflineDx12,
    CheckLive,
    Help,
    Version,
}

/// Never start the interactive Teacher window for an unrecognized installer
/// or support-tool argument: a stray flag must fail closed, not block a script.
fn parse_launch_action(args: &[OsString]) -> Result<LaunchAction, &'static str> {
    match args {
        [] => Ok(LaunchAction::Ui),
        [flag] => match flag.to_str() {
            Some("--offline") => Ok(LaunchAction::Offline),
            Some("--offline-dx12") => Ok(LaunchAction::OfflineDx12),
            Some("--check-live") => Ok(LaunchAction::CheckLive),
            Some("--help" | "-h") => Ok(LaunchAction::Help),
            Some("--version" | "-V") => Ok(LaunchAction::Version),
            _ => Err("unsupported Teacher UI argument"),
        },
        _ => Err("expected at most one Teacher UI argument"),
    }
}

fn requested_action() -> LaunchAction {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    parse_launch_action(&args).unwrap_or_else(|error| {
        eprintln!("{error}; run classmesh-teacher-ui --help for usage");
        std::process::exit(2);
    })
}

fn print_help() {
    println!(
        "Usage: classmesh-teacher-ui [--offline | --offline-dx12 | --check-live | --help | --version]"
    );
    println!("Live mode requires provisioned Teacher identity and approved roster verification.");
    println!(
        "--check-live verifies protected configuration and enrolled QUIC without opening a window."
    );
    println!("--offline explicitly starts the disconnected diagnostic console.");
    println!(
        "--offline-dx12 requires an experimental build and starts only the disconnected software-rendered console."
    );
}

fn print_version() {
    println!("classmesh-teacher-ui {}", env!("CARGO_PKG_VERSION"));
}

#[cfg(windows)]
fn main() -> eframe::Result<()> {
    match requested_action() {
        action @ (LaunchAction::Ui | LaunchAction::CheckLive) => {
            if let Err(error) = classmesh_teacher::connected_ui_launcher::run_installed_teacher(
                action == LaunchAction::CheckLive,
            ) {
                eprintln!("Teacher Live Mode denied: {error} (use --offline for diagnostics)");
                std::process::exit(3);
            }
            Ok(())
        }
        LaunchAction::Offline => classmesh_teacher::ui_egui::run_teacher_ui(),
        LaunchAction::OfflineDx12 => {
            #[cfg(feature = "experimental-teacher-dx12")]
            {
                classmesh_teacher::ui_egui::run_teacher_ui_dx12()
            }
            #[cfg(not(feature = "experimental-teacher-dx12"))]
            {
                eprintln!(
                    "DX12 offline diagnostics require the experimental-teacher-dx12 build feature"
                );
                std::process::exit(2);
            }
        }
        LaunchAction::Help => {
            print_help();
            Ok(())
        }
        LaunchAction::Version => {
            print_version();
            Ok(())
        }
    }
}

#[cfg(not(windows))]
fn main() {
    match requested_action() {
        LaunchAction::Ui
        | LaunchAction::Offline
        | LaunchAction::OfflineDx12
        | LaunchAction::CheckLive => {
            eprintln!("classmesh-teacher-ui is available on Windows only");
            std::process::exit(1);
        }
        LaunchAction::Help => print_help(),
        LaunchAction::Version => print_version(),
    }
}

#[cfg(test)]
mod tests {
    use super::{LaunchAction, parse_launch_action};
    use std::ffi::OsString;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn no_arguments_launches_ui() {
        assert_eq!(parse_launch_action(&args(&[])), Ok(LaunchAction::Ui));
    }

    #[test]
    fn offline_diagnostics_require_explicit_opt_in() {
        assert_eq!(
            parse_launch_action(&args(&["--offline"])),
            Ok(LaunchAction::Offline)
        );
        assert_eq!(parse_launch_action(&args(&[])), Ok(LaunchAction::Ui));
    }

    #[test]
    fn explicit_dx12_offline_diagnostic_is_never_a_live_launch() {
        assert_eq!(
            parse_launch_action(&args(&["--offline-dx12"])),
            Ok(LaunchAction::OfflineDx12)
        );
        assert_eq!(parse_launch_action(&args(&[])), Ok(LaunchAction::Ui));
        assert_eq!(
            parse_launch_action(&args(&["--offline"])),
            Ok(LaunchAction::Offline)
        );
    }

    #[test]
    fn dx12_offline_diagnostic_rejects_combined_and_unknown_flags() {
        assert!(parse_launch_action(&args(&["--offline-dx12", "--check-live"])).is_err());
        assert!(parse_launch_action(&args(&["--offline", "--offline-dx12"])).is_err());
        assert!(parse_launch_action(&args(&["--dx12"])).is_err());
    }

    #[test]
    fn supported_diagnostic_flags_do_not_launch_ui() {
        assert_eq!(
            parse_launch_action(&args(&["--help"])),
            Ok(LaunchAction::Help)
        );
        assert_eq!(parse_launch_action(&args(&["-h"])), Ok(LaunchAction::Help));
        assert_eq!(
            parse_launch_action(&args(&["--version"])),
            Ok(LaunchAction::Version)
        );
        assert_eq!(
            parse_launch_action(&args(&["-V"])),
            Ok(LaunchAction::Version)
        );
    }

    #[test]
    fn unsupported_and_multiple_flags_fail_closed() {
        assert!(parse_launch_action(&args(&["--unknown"])).is_err());
        assert!(parse_launch_action(&args(&["--offline", "--check-live"])).is_err());
        assert_eq!(
            parse_launch_action(&args(&["--check-live"])),
            Ok(LaunchAction::CheckLive)
        );
        assert!(parse_launch_action(&args(&["--help", "--version"])).is_err());
        assert!(parse_launch_action(&args(&["--"])).is_err());
    }
}

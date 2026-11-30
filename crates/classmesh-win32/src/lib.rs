#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(
    all(windows, not(feature = "experimental-commercial-synthetic")),
    doc = r#"
Default builds do not expose synthetic DPAPI.
```compile_fail
use classmesh_win32::commercial_dpapi;
```
"#
)]

pub mod clipboard_bounds;
#[cfg(all(windows, feature = "experimental-commercial-synthetic"))]
pub mod commercial_dpapi;
pub mod sensitive_pipe_name;
pub mod telemetry_pipe_name;
pub use sensitive_pipe_name::{
    SensitivePipeAdmission, SensitivePipeAdmissionError, SensitivePipeNameBinding,
    sensitive_worker_pipe_name,
};

#[cfg(all(windows, test))]
mod ancestor_mutation;
#[cfg(windows)]
mod clipboard;
#[cfg(windows)]
mod file_security_descriptor;
#[cfg(windows)]
mod input;
// Inert Windows-only security qualification until trusted root attestation.
#[cfg(windows)]
mod named_pipe;
#[cfg(all(windows, any(test, feature = "experimental-trusted-policy")))]
mod nt_relative_directory;
#[cfg(windows)]
pub mod policy_file_origin;
#[cfg(windows)]
mod power;
#[cfg(windows)]
pub mod program_data_known_folder;
#[cfg(windows)]
pub mod protected_app_bootstrap;
#[cfg(all(
    windows,
    any(
        test,
        feature = "experimental-trusted-policy",
        feature = "trusted-teacher-policy"
    )
))]
mod registry_epoch;
#[cfg(all(windows, test))]
mod retained_policy_reader;
#[cfg(windows)]
mod sensitive_pipe_listener;
#[cfg(windows)]
mod session;
#[cfg(windows)]
mod session_process;
#[cfg(all(windows, any(test, feature = "experimental-trusted-policy")))]
mod shared_ancestor_acl;
#[cfg(all(windows, any(test, feature = "experimental-trusted-policy")))]
mod system_volume;
#[cfg(windows)]
mod teacher_interaction;
#[cfg(all(windows, feature = "trusted-teacher-policy"))]
pub mod teacher_policy;
#[cfg(windows)]
mod telemetry_pipe;
#[cfg(windows)]
mod workstation;

#[cfg(windows)]
pub use clipboard::read_clipboard_unicode;
#[cfg(windows)]
pub use input::{
    ABSOLUTE_COORDINATE_MAX, InputAction, InputDesktopUnavailable, InputError, InputInjector,
    InputKey, MouseButton,
};
#[cfg(windows)]
pub use named_pipe::{NamedPipeClient, NamedPipeServer, PipeError, PipePeer, worker_pipe_name};
#[cfg(windows)]
pub use power::{
    SystemPowerAction, SystemPowerController, SystemPowerError, SystemPowerRequestOutcome,
    Win32SystemPowerController,
};
#[cfg(windows)]
pub use sensitive_pipe_listener::SensitivePipeListener;
#[cfg(windows)]
pub use session::current_session_id;
#[cfg(windows)]
pub use session_process::{
    LaunchError, SessionProcess, launch_worker_in_session, session_user_sid,
};
#[cfg(windows)]
pub use telemetry_pipe::{ReceiverTelemetryPipeClient, ReceiverTelemetryPipeListener};

#[cfg(windows)]
pub use teacher_interaction::{
    OpenTargetLauncher, TeacherInteractionAcceptance, TeacherInteractionExecutionError,
    TeacherMessagePresenter, Win32OpenTargetLauncher, Win32TeacherMessagePresenter,
    WindowsAppIdentity, confirm_teacher_message,
};
#[cfg(windows)]
pub use workstation::{Win32WorkstationLocker, WorkstationLockError, WorkstationLocker};

#[cfg(all(windows, any(test, feature = "experimental-trusted-policy")))]
pub mod trusted_policy;

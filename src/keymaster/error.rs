// Copyright 2020, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Keystore error provides convenience methods and types for Keystore error handling.
//!
//! Here are some important types and helper functions:
//!
//! `Error` type encapsulate Keystore, Keymint, and Binder errors. It is used internally by
//! Keystore to diagnose error conditions that need to be reported to the client.
//!
//! `SerializedError` is used send error codes on the wire.
//!
//! `into_[logged_]binder` is a convenience method used to convert `anyhow::Error` into
//! `SerializedError` wire type.
//!
//! Keystore functions should use `anyhow::Result` to return error conditions, and context should
//! be added every time an error is forwarded.

pub use crate::android::hardware::security::keymint::ErrorCode::ErrorCode;
pub use crate::android::system::keystore2::ResponseCode::ResponseCode;
use crate::keymaster::utils::AppUid;
use crate::selinux;
use log::{log, warn, Level};
use rsbinder::BinderResult;
use rsbinder::{ExceptionCode, Status as BinderStatus, StatusCode};
use std::cmp::PartialEq;

#[cfg(test)]
pub mod tests;

/// This is the main Keystore error type. It wraps the Keystore `ResponseCode` generated
/// from AIDL in the `Rc` variant and Keymint `ErrorCode` in the Km variant.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// Wraps a Keystore `ResponseCode` as defined by the Keystore AIDL interface specification.
    ///
    /// Formatted with the AIDL member name, matching stock keystore2's
    /// `Error::Rc({0:?})` over the generated enum, which prints
    /// `r#KEY_NOT_FOUND` rather than rsbinder's `ResponseCode(7)`.
    #[error("Error::Rc({})", format_response_code(*.0))]
    Rc(ResponseCode),
    /// Wraps a Keymint `ErrorCode` as defined by the Keymint AIDL interface specification.
    ///
    /// Same stock member-name formatting as [`Error::Rc`].
    #[error("Error::Km({})", format_error_code(*.0))]
    Km(ErrorCode),
    /// Wraps a Binder exception code other than a service specific exception.
    #[error("Binder exception code {0:?}, {1:?}")]
    Binder(ExceptionCode, i32),
    /// Wraps a Binder status code.
    #[error("Binder transaction error {0:?}")]
    BinderTransaction(StatusCode),
}

pub type KsError = Error;

/// Log a client-triggered error according to the error log level policy.
pub fn log_client_error(level: Option<Level>, e: &anyhow::Error) {
    if let Some(level) = level {
        let uid = AppUid::calling();
        log!(level, "{e:?} for {uid:?}");
    }
}

/// Log a client-triggered error.
///
/// Use `log_client_err!(e)` to log according to the error log level policy.
/// This policy reduces noise for expected or benign client-triggered errors.
/// Use `log_client_err!(e, level)` to override the default error log level.
#[macro_export]
macro_rules! log_client_err {
    ($e:expr) => {
        $crate::keymaster::error::log_client_error(
            $crate::keymaster::error::get_log_level(&$e),
            &$e,
        )
    };
    ($e:expr, $level:expr) => {
        $crate::keymaster::error::log_client_error(Some($level), &$e)
    };
}

impl Error {
    /// Short hand for `Error::Rc(ResponseCode::SYSTEM_ERROR)`
    pub fn sys() -> Self {
        Error::Rc(ResponseCode::SYSTEM_ERROR)
    }

    /// Short hand for `Error::Rc(ResponseCode::PERMISSION_DENIED)`
    pub fn perm() -> Self {
        Error::Rc(ResponseCode::PERMISSION_DENIED)
    }

    /// Returns the log level for the error.
    pub fn log_level(&self) -> Option<Level> {
        match self {
            // Client app using a wrong alias
            Error::Rc(ResponseCode::KEY_NOT_FOUND) => None,
            // Some clients use this error to determine if the device has been unlocked recently
            Error::Km(ErrorCode::KEY_USER_NOT_AUTHENTICATED) => Some(Level::Info),
            // Optional feature that other system components (e.g. vold) try to use if present,
            // but can cope and fall back if the feature is unavailable.
            Error::Km(ErrorCode::ROLLBACK_RESISTANCE_UNAVAILABLE) => Some(Level::Info),
            _ => Some(Level::Error),
        }
    }
}

/// Get the log level for the given error based on its root cause.
pub fn get_log_level(e: &anyhow::Error) -> Option<Level> {
    match e.root_cause().downcast_ref::<Error>() {
        Some(e) => e.log_level(),
        _ => Some(Level::Error),
    }
}

/// AIDL enum member names for the codes that can cross Binder, in the order the
/// checked-in AIDL declares them.
///
/// Stock keystore2 formats these enums with `{0:?}` over the generated AIDL
/// enums, which print the member name (`r#KEY_NOT_FOUND`). The rsbinder derive
/// prints `ResponseCode(7)` instead, which no stock keystore2 build emits, so
/// the wire-facing diagnostics format the member name explicitly.
mod aidl_names {
    pub(crate) fn response_code_debug_name(code: i32) -> Option<&'static str> {
        Some(match code {
            2 => "LOCKED",
            3 => "UNINITIALIZED",
            4 => "SYSTEM_ERROR",
            6 => "PERMISSION_DENIED",
            7 => "KEY_NOT_FOUND",
            8 => "VALUE_CORRUPTED",
            17 => "KEY_PERMANENTLY_INVALIDATED",
            18 => "BACKEND_BUSY",
            19 => "OPERATION_BUSY",
            20 => "INVALID_ARGUMENT",
            21 => "TOO_MUCH_DATA",
            22 => "OUT_OF_KEYS",
            23 => "OUT_OF_KEYS_REQUIRES_SYSTEM_UPGRADE",
            24 => "OUT_OF_KEYS_PENDING_INTERNET_CONNECTIVITY",
            25 => "OUT_OF_KEYS_TRANSIENT_ERROR",
            26 => "OUT_OF_KEYS_PERMANENT_ERROR",
            27 => "GET_ATTESTATION_APPLICATION_ID_FAILED",
            28 => "INFO_NOT_AVAILABLE",
            29 => "TOO_MANY_APP_KEYS",
            30 => "TOO_MANY_APP_KEYS_SDK37",
            _ => return None,
        })
    }
    pub(crate) fn error_code_debug_name(code: i32) -> Option<&'static str> {
        Some(match code {
            0 => "OK",
            -1 => "ROOT_OF_TRUST_ALREADY_SET",
            -2 => "UNSUPPORTED_PURPOSE",
            -3 => "INCOMPATIBLE_PURPOSE",
            -4 => "UNSUPPORTED_ALGORITHM",
            -5 => "INCOMPATIBLE_ALGORITHM",
            -6 => "UNSUPPORTED_KEY_SIZE",
            -7 => "UNSUPPORTED_BLOCK_MODE",
            -8 => "INCOMPATIBLE_BLOCK_MODE",
            -9 => "UNSUPPORTED_MAC_LENGTH",
            -10 => "UNSUPPORTED_PADDING_MODE",
            -11 => "INCOMPATIBLE_PADDING_MODE",
            -12 => "UNSUPPORTED_DIGEST",
            -13 => "INCOMPATIBLE_DIGEST",
            -14 => "INVALID_EXPIRATION_TIME",
            -15 => "INVALID_USER_ID",
            -16 => "INVALID_AUTHORIZATION_TIMEOUT",
            -17 => "UNSUPPORTED_KEY_FORMAT",
            -18 => "INCOMPATIBLE_KEY_FORMAT",
            -19 => "UNSUPPORTED_KEY_ENCRYPTION_ALGORITHM",
            -20 => "UNSUPPORTED_KEY_VERIFICATION_ALGORITHM",
            -21 => "INVALID_INPUT_LENGTH",
            -22 => "KEY_EXPORT_OPTIONS_INVALID",
            -23 => "DELEGATION_NOT_ALLOWED",
            -24 => "KEY_NOT_YET_VALID",
            -25 => "KEY_EXPIRED",
            -26 => "KEY_USER_NOT_AUTHENTICATED",
            -27 => "OUTPUT_PARAMETER_NULL",
            -28 => "INVALID_OPERATION_HANDLE",
            -29 => "INSUFFICIENT_BUFFER_SPACE",
            -30 => "VERIFICATION_FAILED",
            -31 => "TOO_MANY_OPERATIONS",
            -32 => "UNEXPECTED_NULL_POINTER",
            -33 => "INVALID_KEY_BLOB",
            -34 => "IMPORTED_KEY_NOT_ENCRYPTED",
            -35 => "IMPORTED_KEY_DECRYPTION_FAILED",
            -36 => "IMPORTED_KEY_NOT_SIGNED",
            -37 => "IMPORTED_KEY_VERIFICATION_FAILED",
            -38 => "INVALID_ARGUMENT",
            -39 => "UNSUPPORTED_TAG",
            -40 => "INVALID_TAG",
            -41 => "MEMORY_ALLOCATION_FAILED",
            -44 => "IMPORT_PARAMETER_MISMATCH",
            -45 => "SECURE_HW_ACCESS_DENIED",
            -46 => "OPERATION_CANCELLED",
            -47 => "CONCURRENT_ACCESS_CONFLICT",
            -48 => "SECURE_HW_BUSY",
            -49 => "SECURE_HW_COMMUNICATION_FAILED",
            -50 => "UNSUPPORTED_EC_FIELD",
            -51 => "MISSING_NONCE",
            -52 => "INVALID_NONCE",
            -53 => "MISSING_MAC_LENGTH",
            -54 => "KEY_RATE_LIMIT_EXCEEDED",
            -55 => "CALLER_NONCE_PROHIBITED",
            -56 => "KEY_MAX_OPS_EXCEEDED",
            -57 => "INVALID_MAC_LENGTH",
            -58 => "MISSING_MIN_MAC_LENGTH",
            -59 => "UNSUPPORTED_MIN_MAC_LENGTH",
            -60 => "UNSUPPORTED_KDF",
            -61 => "UNSUPPORTED_EC_CURVE",
            -62 => "KEY_REQUIRES_UPGRADE",
            -63 => "ATTESTATION_CHALLENGE_MISSING",
            -64 => "KEYMINT_NOT_CONFIGURED",
            -65 => "ATTESTATION_APPLICATION_ID_MISSING",
            -66 => "CANNOT_ATTEST_IDS",
            -67 => "ROLLBACK_RESISTANCE_UNAVAILABLE",
            -68 => "HARDWARE_TYPE_UNAVAILABLE",
            -69 => "PROOF_OF_PRESENCE_REQUIRED",
            -70 => "CONCURRENT_PROOF_OF_PRESENCE_REQUESTED",
            -71 => "NO_USER_CONFIRMATION",
            -72 => "DEVICE_LOCKED",
            -73 => "EARLY_BOOT_ENDED",
            -74 => "ATTESTATION_KEYS_NOT_PROVISIONED",
            -75 => "ATTESTATION_IDS_NOT_PROVISIONED",
            -76 => "INVALID_OPERATION",
            -77 => "STORAGE_KEY_UNSUPPORTED",
            -78 => "INCOMPATIBLE_MGF_DIGEST",
            -79 => "UNSUPPORTED_MGF_DIGEST",
            -80 => "MISSING_NOT_BEFORE",
            -81 => "MISSING_NOT_AFTER",
            -82 => "MISSING_ISSUER_SUBJECT",
            -83 => "INVALID_ISSUER_SUBJECT",
            -84 => "BOOT_LEVEL_EXCEEDED",
            -85 => "HARDWARE_NOT_YET_AVAILABLE",
            -86 => "MODULE_HASH_ALREADY_SET",
            -87 => "UNSUPPORTED_ML_DSA_VARIANT",
            -100 => "UNIMPLEMENTED",
            -101 => "VERSION_MISMATCH",
            -1000 => "UNKNOWN_ERROR",
            _ => return None,
        })
    }
}

/// Formats a Keystore `ResponseCode` the way stock keystore2 prints it.
///
/// Stock keystore2 formats the AIDL-generated enum with `{0:?}`, whose `Debug`
/// impl writes the declared member name. The generated names are raw
/// identifiers, so the member prints as `r#KEY_NOT_FOUND`. A code outside the
/// generated enum prints as its number.
pub(crate) fn format_response_code(rc: ResponseCode) -> String {
    match aidl_names::response_code_debug_name(rc.0) {
        Some(name) => format!("r#{name}"),
        None => rc.0.to_string(),
    }
}

/// Formats a KeyMint `ErrorCode` the way stock keystore2 prints it.
///
/// See [`format_response_code`]: the AIDL member name with the raw-identifier
/// prefix, or the number for a code the generated enum does not declare.
pub(crate) fn format_error_code(ec: ErrorCode) -> String {
    match aidl_names::error_code_debug_name(ec.0) {
        Some(name) => format!("r#{name}"),
        None => ec.0.to_string(),
    }
}

/// Helper function to map the binder status we get from calls into KeyMint
/// to a Keystore Error. We don't create an anyhow error here to make
/// it easier to evaluate KeyMint errors, which we must do in some cases, e.g.,
/// when diagnosing authentication requirements, update requirements, and running
/// out of operation slots.
pub fn map_km_error<T>(r: BinderResult<T>) -> Result<T, Error> {
    r.map_err(|s| {
        match s.exception_code() {
            ExceptionCode::ServiceSpecific => {
                let se = s.service_specific_error();
                if se < 0 {
                    // Negative service specific errors are KM error codes.
                    Error::Km(ErrorCode(s.service_specific_error()))
                } else {
                    // Non negative error codes cannot be KM error codes.
                    // So we create an `Error::Binder` variant to preserve
                    // the service specific error code for logging.
                    Error::Binder(ExceptionCode::ServiceSpecific, se)
                }
            }
            ExceptionCode::TransactionFailed => {
                let e = s.transaction_error();
                Error::BinderTransaction(e)
            }
            // We create `Error::Binder` to preserve the exception code
            // for logging.
            e_code => Error::Binder(e_code, 0),
        }
    })
}

/// This function is similar to map_km_error only that we don't expect
/// any KeyMint error codes, we simply preserve the exception code and optional
/// service specific exception.
pub fn map_binder_status<T>(r: BinderResult<T>) -> Result<T, Error> {
    r.map_err(|s| match s.exception_code() {
        ExceptionCode::ServiceSpecific => {
            let se = s.service_specific_error();
            Error::Binder(ExceptionCode::ServiceSpecific, se)
        }
        ExceptionCode::TransactionFailed => {
            let e = s.transaction_error();
            Error::BinderTransaction(e)
        }
        e_code => Error::Binder(e_code, 0),
    })
}

/// This function maps a status code onto a Keystore Error.
pub fn map_binder_status_code<T>(r: Result<T, StatusCode>) -> Result<T, Error> {
    r.map_err(Error::BinderTransaction)
}

pub fn map_ks_error(e: Error) -> BinderStatus {
    match e {
        Error::Rc(rc) => {
            BinderStatus::new_service_specific_error(rc.0, Some(format_response_code(rc)))
        }
        Error::Km(ec) => {
            BinderStatus::new_service_specific_error(ec.0, Some(format_error_code(ec)))
        }
        Error::Binder(ExceptionCode::ServiceSpecific, se) => {
            BinderStatus::new_service_specific_error(se, None)
        }
        Error::Binder(ec, _se) => BinderStatus::from(ec),
        Error::BinderTransaction(sc) => BinderStatus::from(sc),
    }
}

pub fn map_ks_result<T>(r: Result<T, Error>) -> Result<T, BinderStatus> {
    r.map_err(map_ks_error)
}

/// Convert an [`anyhow::Error`] to a [`binder::Status`], logging the value
/// along the way (except if it is `KEY_NOT_FOUND`).
pub fn into_logged_binder(e: anyhow::Error) -> BinderStatus {
    log_client_err!(e);
    into_binder(e)
}

/// Directory prefix this tree's rustc invocations report in `file!()`, and the prefix a stock
/// keystore2 build reports for the same source file.
///
/// `file!()` embeds whatever path the compiler was invoked with, so a diagnostic built by
/// `err!()`/`ks_err!()` carries a source path, and so does the `location` field of a
/// `common::Error` once its derived `Debug` is formatted. This tree and a stock tree root those
/// paths differently, so the prefix by itself tells a client which of them handled the request.
const LOCAL_SOURCE_ROOT: &str = "src/keymaster/";
const LOCAL_SOURCE_ROOT_WINDOWS: &str = "src\\keymaster\\";
const STOCK_SOURCE_ROOT: &str = "system/security/keystore2/src/";

/// Re-roots source paths in a diagnostic that is about to leave over binder.
///
/// Only the message goes through this; `log_client_err!` still logs the error as raised.
fn rewrite_source_root(formatted: String) -> String {
    formatted
        .replace(LOCAL_SOURCE_ROOT, STOCK_SOURCE_ROOT)
        .replace(LOCAL_SOURCE_ROOT_WINDOWS, STOCK_SOURCE_ROOT)
}

/// This function turns an anyhow error into an optional CString.
/// This is especially useful to add a message string to a service specific error.
/// If the formatted string was not convertible because it contained a nul byte,
/// None is returned and a warning is logged.
///
/// Source paths in the message are re-rooted, see [`rewrite_source_root`].
pub fn anyhow_error_to_cstring(e: &anyhow::Error) -> Option<String> {
    let formatted = rewrite_source_root(format!("{e:?}"));
    if formatted.contains('\0') {
        warn!("Cannot convert error message to String. It contained a nul byte.");
        None
    } else {
        Some(formatted)
    }
}

/// Convert an [`anyhow::Error`] to a [`binder::Status`].
pub fn into_binder(e: anyhow::Error) -> BinderStatus {
    let rc = anyhow_error_to_serialized_error(&e);
    BinderStatus::new_service_specific_error(rc.0, anyhow_error_to_cstring(&e))
}

/// This type is used to send error codes on the wire.
///
/// Errors are squashed into one number space using following rules:
/// - All Keystore and Keymint errors codes are identity mapped. It's possible because by
///   convention Keystore `ResponseCode` errors are positive, and Keymint `ErrorCode` errors are
///   negative.
/// - `selinux::Error::PermissionDenied` is mapped to `ResponseCode::PERMISSION_DENIED`.
/// - All other error conditions, e.g. Binder errors, are mapped to `ResponseCode::SYSTEM_ERROR`.
///
/// The type should be used to forward all error codes to clients of Keystore AIDL interface and to
/// metrics events.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct SerializedError(pub i32);

/// Returns a SerializedError given a reference to Error.
pub fn error_to_serialized_error(e: &Error) -> SerializedError {
    match e {
        Error::Rc(rcode) => SerializedError(rcode.0),
        Error::Km(ec) => SerializedError(ec.0),
        // Binder errors are reported as system error.
        Error::Binder(_, _) | Error::BinderTransaction(_) => {
            SerializedError(ResponseCode::SYSTEM_ERROR.0)
        }
    }
}

/// Returns a SerializedError given a reference to anyhow::Error.
pub fn anyhow_error_to_serialized_error(e: &anyhow::Error) -> SerializedError {
    let root_cause = e.root_cause();
    match root_cause.downcast_ref::<Error>() {
        Some(e) => error_to_serialized_error(e),
        None => match root_cause.downcast_ref::<selinux::Error>() {
            Some(selinux::Error::PermissionDenied) => {
                SerializedError(ResponseCode::PERMISSION_DENIED.0)
            }
            _ => SerializedError(ResponseCode::SYSTEM_ERROR.0),
        },
    }
}

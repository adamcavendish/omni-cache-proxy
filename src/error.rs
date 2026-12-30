//! Failures retained across requests, tasks and cache operations.
//! Never store input text, credentials, URLs or upstream bodies here.
use std::{fmt, io};

use http::StatusCode;

/// Stage of an HTTP exchange that did not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpPhase {
    /// Construct the request before dispatch.
    Build,
    /// Send the request and wait for headers.
    Request,
    /// Read the response after headers have arrived.
    Body,
}

/// An Omni failure with only safe, structured diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OmniCacheProxyError {
    /// Additional operation information without erasing the underlying failure.
    Context {
        /// Static operation name, independent of request input.
        operation: &'static str,
        /// Original classified failure.
        cause: Box<OmniCacheProxyError>,
    },
    /// A failed filesystem, DNS or socket operation.
    Io {
        /// The failing operation, without a path or address.
        operation: &'static str,
        /// Portable classification of the failure.
        kind: io::ErrorKind,
        /// Platform code, when available.
        os_code: Option<i32>,
    },
    /// TOML syntax or value conversion failed.
    ConfigParse {
        /// Start of the failing span, if the parser identified one.
        offset: Option<usize>,
    },
    /// A field violates a configuration invariant.
    InvalidConfig {
        /// Schema field, optionally qualified by a validated route ID.
        field: String,
        /// Static constraint on this field.
        requirement: &'static str,
    },
    /// Zero is invalid for this field.
    ZeroLimit {
        /// Schema field requiring a positive value.
        field: &'static str,
    },
    /// A scoped token entry could not be parsed.
    InvalidScope {
        /// One-based position in the list of entries.
        entry: usize,
        /// Static constraint violated by this entry.
        requirement: &'static str,
    },
    /// A mandatory credential is absent.
    MissingSecret {
        /// Name of the configuration variable only.
        variable: &'static str,
    },
    /// The configured credential file contains no value.
    EmptySecret,
    /// The binary could not initialize a TLS component.
    Tls {
        /// Certificate, key or verifier being initialized.
        component: &'static str,
    },
    /// The process probe received an unsuccessful response.
    Healthcheck(StatusCode),
    /// A routing prefix or surface is absent.
    RouteNotFound,
    /// Client path validation failed before dispatch.
    InvalidPath(&'static str),
    /// Client request body exceeded the configured bound.
    RequestTooLarge,
    /// This HTTP method is unsupported on the selected surface.
    UnsupportedMethod,
    /// The upstream URL lacks a usable authority or scheme.
    InvalidUrl,
    /// A host or port is outside the route policy.
    TargetNotAllowed,
    /// A peer failed address policy checks.
    SsrfBlocked,
    /// CONNECT requires an explicit, valid host and port.
    InvalidAuthority,
    /// The TCP tunnel could not be opened in time.
    ConnectTimeout,
    /// The selected route points to a missing proxy.
    MissingProxy,
    /// The outbound client could not be initialized.
    HttpClient,
    /// A transport failure distinct from an HTTP response.
    Http {
        /// True for a hop through the configured outbound proxy.
        proxied: bool,
        /// Last phase attempted.
        phase: HttpPhase,
        /// Whether the transport reported a timeout.
        timeout: bool,
    },
    /// An invalid redirect target cannot be followed.
    InvalidRedirect,
    /// An index redirect left its authorized origin.
    CrossOriginRedirect,
    /// The permitted redirect count was exhausted.
    RedirectLimit,
    /// A dependent resource could not be resolved from this status.
    DependencyStatus {
        /// Resource needed by the operation.
        resource: &'static str,
        /// Response to the prerequisite request.
        status: StatusCode,
    },
    /// An index does not have the expected structure.
    InvalidMetadata(&'static str),
    /// A signed or cached index is missing a required record.
    MissingEntry(&'static str),
    /// A document is not UTF-8.
    InvalidUtf8(&'static str),
    /// A payload could not be decoded in the declared format.
    InvalidEncoding(&'static str),
    /// A response could not be serialized.
    Encode(&'static str),
    /// A parser crossed the configured byte limit.
    ByteLimit {
        /// Input being bounded.
        resource: &'static str,
        /// Maximum size in bytes.
        limit: u64,
    },
    /// Too many records for a bounded index parser.
    EntryLimit {
        /// Input being bounded.
        resource: &'static str,
        /// Maximum number of records.
        limit: u64,
    },
    /// A download ended before all declared bytes were available.
    Truncated(&'static str),
    /// A payload differs from its trusted length.
    LengthMismatch {
        /// Type of payload.
        resource: &'static str,
        /// Declared bytes.
        expected: u64,
        /// Received bytes.
        actual: u64,
    },
    /// Payload verification failed.
    Integrity(&'static str),
    /// A required digest is missing or unsupported.
    InvalidDigest(&'static str),
    /// A bounded worker exceeded its deadline.
    TaskTimeout(&'static str),
    /// A task exited before it could deliver its result.
    WorkerStopped(&'static str),
    /// The bare repository could not be initialized.
    GitRepositoryInit,
    /// A Git snapshot or its index cannot fit the workspace budget.
    GitWorkspaceLimit,
    /// The request responsible for a shared read was cancelled.
    ReadCancelled,
    /// The signing key ring has no current key.
    NoActiveKey,
    /// A sealed reference is not decodable.
    MalformedToken,
    /// The key ring cannot verify this key ID.
    UnknownKid,
    /// A sealed reference failed authentication.
    InvalidSignature,
    /// The lifetime of a sealed reference elapsed.
    TokenExpired,
    /// A sealed reference belongs to a different route.
    RouteMismatch,
    /// No usable verification key was loaded.
    InvalidKeyring,
    /// A signed document could not be parsed.
    InvalidCleartext,
    /// The configured keys did not authenticate the document.
    UntrustedSignature,
    /// The InRelease date was invalid or absent.
    InvalidDate,
    /// The signed date exceeded the permitted clock skew.
    FutureDate,
    /// The signed metadata is no longer valid.
    ExpiredValidUntil {
        /// Signed deadline in UTC seconds.
        valid_until: i64,
        /// Observed time in UTC seconds.
        now: i64,
    },
    /// Refresh idempotency key reused for a different request.
    RefreshConflict,
    /// The concurrent refresh limit has been reached.
    RefreshBusy,
    /// Inventory page position was invalid.
    InvalidCursor,
    /// The inventory query is too long.
    QueryTooLong,
    /// Object exceeds the per-file spool budget.
    ObjectTooLarge {
        /// Configured maximum in bytes.
        limit: u64,
    },
    /// Other in-flight objects are consuming the available staging budget.
    ConcurrentBudgetExhausted {
        /// Total budget in bytes.
        limit: u64,
    },
    /// Storage endpoint configuration is invalid.
    InvalidEndpoint,
    /// The request cannot be encoded as HTTP.
    StorageHeader,
    /// An object was absent when read.
    ObjectNotFound,
    /// Backend availability failure before dispatch.
    StoreUnavailable,
    /// An operation returned an unexpected HTTP status.
    StorageStatus {
        /// Storage request that failed.
        operation: &'static str,
        /// Status without the potentially sensitive response body.
        status: StatusCode,
    },
    /// A successful object response did not carry a required validator.
    MissingEtag(&'static str),
    /// A write may have reached storage before transport failed.
    WriteOutcomeUnknown {
        /// The specific failure after dispatch.
        cause: Box<OmniCacheProxyError>,
    },
    /// A conditional write returned a conflict.
    PreconditionFailed,
    /// A ledger update exhausted its retry budget.
    CasConflictExhausted,
    /// An object range could not be satisfied.
    InvalidRange,
    /// A ledger cannot be decoded.
    CorruptLedger {
        /// Storage shard being decoded.
        shard_id: u32,
    },
    /// A reader does not support this ledger schema.
    UnsupportedSchema(u32),
    /// The stored ledger and this replica use different epochs.
    StorageEpochMismatch {
        /// Epoch read from storage.
        ledger: u64,
        /// Epoch expected by this replica.
        local: u64,
    },
    /// The shard cannot accommodate a reservation.
    QuotaExceeded {
        /// Requested bytes.
        requested: u64,
        /// Free bytes.
        available: u64,
    },
    /// The ledger has no space for another entry.
    EntryLimitReached {
        /// Maximum entry count.
        limit: u32,
    },
    /// A competing publication already owns the reservation.
    ActiveTicketExists,
    /// A publication no longer owns a ticket.
    InvalidTicket,
    /// Another update won the race for this generation.
    Superseded,
    /// An object is incompatible with the envelope format.
    CorruptEnvelope,
}

// thiserror 2 derives a source of type Box<Self> for recursive fields.
// Expose the concrete failure so downcasts work at every level.
impl std::error::Error for OmniCacheProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Context { cause, .. } | Self::WriteOutcomeUnknown { cause } => {
                Some(cause.as_ref())
            }
            _ => None,
        }
    }
}

// The admin wire contract carries a diagnostic string, never the enum layout.
impl serde::Serialize for OmniCacheProxyError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl fmt::Display for OmniCacheProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Context { operation, cause } => write!(f, "{operation}: {cause}"),
            Self::Io {
                operation,
                kind,
                os_code,
            } => {
                write!(f, "{operation}: {kind}")?;
                if let Some(code) = os_code {
                    write!(f, " (OS code {code})")?;
                }
                Ok(())
            }
            Self::ConfigParse { offset } => {
                f.write_str("invalid TOML configuration")?;
                if let Some(offset) = offset {
                    write!(f, " at byte offset {offset}")?;
                }
                Ok(())
            }
            Self::InvalidConfig { field, requirement } => {
                write!(f, "invalid configuration: {field} {requirement}")
            }
            Self::ZeroLimit { field } => write!(f, "{field} must be greater than zero"),
            Self::InvalidScope { entry, requirement } => write!(
                f,
                "invalid scoped admin token entry #{entry}: {requirement}"
            ),
            Self::MissingSecret { variable } => {
                write!(f, "{variable} or {variable}_FILE is required")
            }
            Self::EmptySecret => f.write_str("empty secret file"),
            Self::Tls { component } => write!(f, "invalid TLS configuration for {component}"),
            Self::Healthcheck(value) => write!(f, "healthcheck returned HTTP {value}"),
            Self::RouteNotFound => f.write_str("route not found"),
            Self::InvalidPath(value) => write!(f, "invalid {value} path"),
            Self::RequestTooLarge => f.write_str("request body exceeds 16 MiB limit"),
            Self::UnsupportedMethod => f.write_str("unsupported HTTP method"),
            Self::InvalidUrl => f.write_str("invalid upstream URL"),
            Self::TargetNotAllowed => f.write_str("target is not in the route allowlist"),
            Self::SsrfBlocked => f.write_str("SSRF policy blocked disallowed IP"),
            Self::InvalidAuthority => f.write_str("invalid CONNECT authority"),
            Self::ConnectTimeout => f.write_str("upstream TCP connect timed out"),
            Self::MissingProxy => f.write_str("unknown outbound proxy"),
            Self::HttpClient => f.write_str("could not initialize HTTP client"),
            Self::Http {
                proxied,
                phase,
                timeout,
            } => write!(
                f,
                "upstream {phase:?} failed (proxied={proxied}, timeout={timeout})"
            ),
            Self::InvalidRedirect => f.write_str("invalid upstream redirect"),
            Self::CrossOriginRedirect => f.write_str("index redirect changed origin"),
            Self::RedirectLimit => f.write_str("upstream redirect limit exceeded"),
            Self::DependencyStatus { resource, status } => {
                write!(f, "{resource} returned HTTP {status}")
            }
            Self::InvalidMetadata(value) => write!(f, "invalid {value} metadata"),
            Self::MissingEntry(value) => write!(f, "missing {value} entry"),
            Self::InvalidUtf8(value) => write!(f, "{value} is not valid UTF-8"),
            Self::InvalidEncoding(value) => write!(f, "invalid {value} encoding"),
            Self::Encode(value) => write!(f, "could not serialize {value}"),
            Self::ByteLimit { resource, limit } => write!(f, "{resource} exceeds {limit} bytes"),
            Self::EntryLimit { resource, limit } => write!(f, "{resource} exceeds {limit} entries"),
            Self::Truncated(value) => write!(f, "truncated {value}"),
            Self::LengthMismatch {
                resource,
                expected,
                actual,
            } => write!(
                f,
                "{resource} length mismatch: expected {expected}, got {actual}"
            ),
            Self::Integrity(value) => write!(f, "{value} integrity check failed"),
            Self::InvalidDigest(value) => write!(f, "missing or unsupported {value} digest"),
            Self::TaskTimeout(operation) => write!(f, "{operation} timed out"),
            Self::WorkerStopped(operation) => write!(f, "{operation} worker stopped"),
            Self::GitRepositoryInit => f.write_str("could not initialize Git mirror"),
            Self::GitWorkspaceLimit => f.write_str("Git workspace limit exceeded"),
            Self::ReadCancelled => f.write_str("shared read cancelled"),
            Self::NoActiveKey => f.write_str("no active signing key configured"),
            Self::MalformedToken => f.write_str("malformed sealed token"),
            Self::UnknownKid => f.write_str("unknown signing key"),
            Self::InvalidSignature => f.write_str("invalid sealed token signature"),
            Self::TokenExpired => f.write_str("sealed token expired"),
            Self::RouteMismatch => f.write_str("sealed token route mismatch"),
            Self::InvalidKeyring => f.write_str("invalid OpenPGP keyring"),
            Self::InvalidCleartext => f.write_str("invalid OpenPGP cleartext signature"),
            Self::UntrustedSignature => f.write_str("untrusted upstream signature"),
            Self::InvalidDate => f.write_str("InRelease Date header missing or invalid"),
            Self::FutureDate => f.write_str("InRelease Date is too far in the future"),
            Self::ExpiredValidUntil { valid_until, now } => write!(
                f,
                "InRelease Valid-Until has expired (valid_until={valid_until}, now={now})"
            ),
            Self::RefreshConflict => f.write_str("refresh idempotency conflict"),
            Self::RefreshBusy => f.write_str("refresh queue full"),
            Self::InvalidCursor => f.write_str("invalid cursor"),
            Self::QueryTooLong => f.write_str("query exceeds 256 bytes"),
            Self::ObjectTooLarge { limit } => {
                write!(f, "object exceeds max_single_object_bytes ({limit} bytes)")
            }
            Self::ConcurrentBudgetExhausted { limit } => {
                write!(f, "concurrent fill budget exhausted ({limit} bytes)")
            }
            Self::InvalidEndpoint => f.write_str("invalid S3 endpoint URL"),
            Self::StorageHeader => f.write_str("invalid S3 request header"),
            Self::ObjectNotFound => f.write_str("object not found"),
            Self::StoreUnavailable => f.write_str("object store unavailable"),
            Self::StorageStatus { operation, status } => {
                write!(f, "S3 {operation} returned HTTP {status}")
            }
            Self::MissingEtag(value) => write!(f, "S3 {value} missing ETag"),
            Self::WriteOutcomeUnknown { cause } => {
                write!(f, "object write outcome unknown: {cause}")
            }
            Self::PreconditionFailed => f.write_str("conditional precondition failed"),
            Self::CasConflictExhausted => f.write_str("CAS conflict retry limit exceeded"),
            Self::InvalidRange => f.write_str("invalid object range"),
            Self::CorruptLedger { shard_id } => write!(f, "corrupt shard ledger {shard_id}"),
            Self::UnsupportedSchema(value) => {
                write!(f, "unsupported ledger schema version {value}")
            }
            Self::StorageEpochMismatch { ledger, local } => {
                write!(f, "storage epoch mismatch: ledger={ledger}, local={local}")
            }
            Self::QuotaExceeded {
                requested,
                available,
            } => write!(
                f,
                "shard capacity exhausted: requested {requested}B, available {available}B"
            ),
            Self::EntryLimitReached { limit } => write!(f, "shard entry limit reached ({limit})"),
            Self::ActiveTicketExists => {
                f.write_str("active unexpired publication ticket already exists for key")
            }
            Self::InvalidTicket => {
                f.write_str("publication ticket is missing, expired, or superseded")
            }
            Self::Superseded => f.write_str("entry generation or revision superseded"),
            Self::CorruptEnvelope => f.write_str("corrupt object envelope"),
        }
    }
}

impl OmniCacheProxyError {
    /// Attach safe operation metadata without changing recovery semantics.
    pub fn context(self, operation: &'static str) -> Self {
        Self::Context {
            operation,
            cause: Box::new(self),
        }
    }

    /// Skip annotations while retaining decisions such as uncertain writes.
    pub fn root(&self) -> &Self {
        let mut error = self;
        while let Self::Context { cause, .. } = error {
            error = cause;
        }
        error
    }

    pub(crate) fn io(operation: &'static str, error: io::Error) -> Self {
        Self::Io {
            operation,
            kind: error.kind(),
            os_code: error.raw_os_error(),
        }
    }

    pub(crate) fn config(field: impl Into<String>, requirement: &'static str) -> Self {
        Self::InvalidConfig {
            field: field.into(),
            requirement,
        }
    }

    pub(crate) fn uncertain(self) -> Self {
        Self::WriteOutcomeUnknown {
            cause: Box::new(self),
        }
    }

    pub(crate) fn http(proxied: bool, phase: HttpPhase, timeout: bool) -> Self {
        Self::Http {
            proxied,
            phase,
            timeout,
        }
    }

    /// Staging limits may permit an uncached response. Disk failures are distinct.
    pub(crate) fn is_spool_limit(&self) -> bool {
        matches!(
            self.root(),
            Self::ObjectTooLarge { .. } | Self::ConcurrentBudgetExhausted { .. }
        )
    }

    pub(crate) fn dependency_status(&self) -> StatusCode {
        match self.root() {
            Self::DependencyStatus { status, .. } => *status,
            _ => StatusCode::BAD_GATEWAY,
        }
    }

    pub(crate) fn decode(format: &'static str, e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::UnexpectedEof => Self::Truncated(format),
            _ => Self::InvalidEncoding(format),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;
    use crate::config::{Config, secrets::SigningKeyRing};
    use crate::upstreams::pypi_token::verify_pypi_file_ref;

    #[test]
    fn context_preserves_write_certainty_and_concrete_sources() {
        let timeout = OmniCacheProxyError::http(false, HttpPhase::Request, true);
        let unknown = timeout.clone().uncertain();
        let annotated = unknown.clone().context("S3 PUT").context("commit");
        assert_eq!(annotated, annotated.clone());
        assert_eq!(annotated.root(), &unknown);
        assert_ne!(timeout, unknown);
        assert_ne!(
            timeout,
            OmniCacheProxyError::http(true, HttpPhase::Request, true)
        );
        assert_ne!(
            timeout,
            OmniCacheProxyError::http(false, HttpPhase::Body, true)
        );
        assert_ne!(
            timeout,
            OmniCacheProxyError::http(false, HttpPhase::Request, false)
        );
        let mut current = &annotated;
        for expected in [&unknown.clone().context("S3 PUT"), &unknown, &timeout] {
            current = current
                .source()
                .unwrap()
                .downcast_ref::<OmniCacheProxyError>()
                .unwrap();
            assert_eq!(current, expected);
        }
        assert!(current.source().is_none());
    }

    #[test]
    fn inputs_never_enter_diagnostics_or_sources() {
        let config = Config::from_toml_str("password = 'fixture-secret").unwrap_err();
        assert!(matches!(
            config,
            OmniCacheProxyError::ConfigParse { offset: Some(_) }
        ));
        let ring = SigningKeyRing {
            active_kid: "test".into(),
            keys: Default::default(),
        };
        let token = verify_pypi_file_ref(&ring, "fixture-secret.a.b", "test", 0).unwrap_err();
        assert_eq!(token, OmniCacheProxyError::UnknownKid);
        let io = OmniCacheProxyError::io(
            "read",
            io::Error::new(io::ErrorKind::PermissionDenied, "fixture-secret"),
        );
        assert!(matches!(
            io,
            OmniCacheProxyError::Io {
                kind: io::ErrorKind::PermissionDenied,
                ..
            }
        ));
        for error in [config, token, io] {
            let wrapped = error.context("validate");
            let mut cause: Option<&(dyn Error + 'static)> = Some(&wrapped);
            while let Some(err) = cause {
                assert!(!format!("{err:?} {err}").contains("fixture-secret"));
                cause = err.source();
            }
        }
    }
}

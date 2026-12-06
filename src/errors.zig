/// Error set shared by the ported SEAL modules.
///
/// Mirrors the exception-to-error mapping in the design document (§6.3):
/// user-facing validation failures map to `InvalidArgument`/`InvalidParameters`,
/// malformed inputs to `InvalidCiphertext`/`InvalidKey`, and so on.
pub const Error = error{
    OutOfMemory,
    InvalidArgument,
    InvalidParameters,
    InvalidCiphertext,
    InvalidKey,
    InvalidIndex,
    InvalidState,
    Unsupported,
    Io,
    Compression,
};

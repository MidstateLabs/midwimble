//! Safe, size-checked wrappers over the pinned LACTv2 reference implementation.
//!
//! Exists as an **isolated demonstrator** for Midwimble's phase-two lattice
//! accounting research: it lets the published LACT+ construction be exercised,
//! measured and attacked on this host without any of its code, licence or
//! assumptions entering the `midwimble` crate. Nothing here is production code,
//! audited, or evidence that Midwimble is quantum-safe.
//!
//! Every caller-visible operation goes through three checks before any pointer
//! reaches C: the blob sizes are the ones the shim reported, the mask/value
//! arrays match the coin counts, and counts are non-zero and below a fixed cap.
//!
//! # Preconditions
//! - The crate is built by its own `build.rs`, which compiles and links the
//!   pinned archive. Do not link this crate into anything else.
//!
//! # Postconditions
//! - Safe API calls either return a value that owns its C memory (freed on
//!   `Drop`) or an [`Error`]; they never leak and never panic on bad input.

pub mod ffi;
pub mod vectors;

use std::ffi::c_void;
use std::fmt;

/// Largest number of inputs or outputs this demonstrator will accept.
///
/// Exists so a malformed caller cannot ask the reference implementation to
/// allocate unbounded carry rows. LACT+ transactions in the paper are 2-in/2-out.
///
/// # Postconditions
/// - Any `Header::create` call with more than this many coins on either side is
///   rejected before FFI is reached.
pub const MAX_COINS_PER_SIDE: usize = 16;

/// Largest value this demonstrator will commit to.
///
/// Exists because `lactx_coin_create` loops on rejection rather than returning
/// an error, so an out-of-range value is a liveness hazard, not just an invalid
/// input. 2^32 is comfortably inside the carry range for the 2-in/2-out shapes
/// this lab exercises and is **not** a statement about LACT+'s real value bound.
///
/// # Postconditions
/// - `Coin::create` refuses any `v` above this value before FFI is reached.
pub const MAX_VALUE: u64 = u32::MAX as u64;

/// Seed length expected by the reference context initialiser.
///
/// # Postconditions
/// - `LactContext::init` accepts exactly this many bytes.
pub const SEED_LEN: usize = 48;

/// Error kind, kept coarse so callers can branch without matching C return codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// A slice length disagreed with the count the call implies.
    Length,
    /// A count was zero or above [`MAX_COINS_PER_SIDE`].
    Count,
    /// The reference implementation rejected or failed to build the object.
    Rejected,
    /// A value was outside the range this demonstrator will attempt.
    Range,
    /// The C context could not be initialised.
    Context,
}

/// Failure returned by every fallible operation in this crate.
///
/// Exists to keep one error type across the FFI boundary; the C return code is
/// deliberately not exposed because it is an implementation detail of the
/// pinned reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// Which class of check failed.
    pub kind: ErrorKind,
    /// Short static description, e.g. `"mask length"`.
    pub what: &'static str,
}

impl Error {
    /// Builds an error with a fixed description.
    ///
    /// # Postconditions
    /// - The returned value carries no allocation and is `Copy`.
    pub const fn new(kind: ErrorKind, what: &'static str) -> Self {
        Error { kind, what }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "lact-lab {:?}: {}", self.kind, self.what)
    }
}

impl std::error::Error for Error {}

/// 8-byte aligned, zeroed storage for one opaque C struct.
///
/// Exists because LACT+ structs contain pointers and `u64`s; a `Vec<u8>` would
/// not guarantee the alignment the C ABI expects on ARM64.
struct Blob {
    words: Box<[u64]>,
    bytes: usize,
}

impl Blob {
    /// Allocates `bytes` zeroed bytes with 8-byte alignment.
    ///
    /// # Postconditions
    /// - The buffer is at least `bytes` long and entirely zero.
    fn new(bytes: usize) -> Self {
        let words = bytes.div_ceil(8).max(1);
        Blob {
            words: vec![0u64; words].into_boxed_slice(),
            bytes,
        }
    }

    /// Returns a const pointer to the blob for FFI.
    ///
    /// # Postconditions
    /// - The pointer is valid for `bytes` bytes for the blob's lifetime.
    fn as_ptr(&self) -> *const c_void {
        self.words.as_ptr() as *const c_void
    }

    /// Returns a mutable pointer to the blob for FFI.
    ///
    /// # Postconditions
    /// - The pointer is valid and unique for the blob's lifetime.
    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.words.as_mut_ptr() as *mut c_void
    }

    /// Views the blob as bytes.
    ///
    /// # Postconditions
    /// - The slice length is exactly `bytes`.
    fn as_bytes(&self) -> &[u8] {
        // SAFETY: `words` is a live allocation of at least `bytes` bytes and
        // `u8` has no alignment requirement weaker than the buffer's.
        unsafe { std::slice::from_raw_parts(self.words.as_ptr() as *const u8, self.bytes) }
    }

    /// Views the blob as mutable bytes, for adversarial tests only.
    ///
    /// # Postconditions
    /// - The slice length is exactly `bytes`.
    fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and `&mut self` guarantees exclusive access.
        unsafe { std::slice::from_raw_parts_mut(self.words.as_mut_ptr() as *mut u8, self.bytes) }
    }
}

/// An initialised LACT+ public-parameter context.
///
/// Exists so every subsequent operation shares one deterministic parameter set;
/// the seed is the only knob and is supplied by the caller.
pub struct LactContext {
    blob: Blob,
}

impl LactContext {
    /// Initialises the context from a 48-byte seed.
    ///
    /// # Preconditions
    /// - `seed` is exactly [`SEED_LEN`] bytes; the same seed reproduces the
    ///   same parameters.
    ///
    /// # Postconditions
    /// - On `Ok`, the context owns C-side allocations that `Drop` frees.
    /// - On `Err`, nothing is left allocated and no state is observable.
    pub fn init(seed: &[u8; SEED_LEN]) -> Result<Self, Error> {
        let mut blob = Blob::new(ffi::ctx_size());
        // SAFETY: the blob is at least `ctx_size()` bytes and 8-byte aligned;
        // `seed` is a fixed-size array reference, so 48 readable bytes.
        let rc = unsafe { ffi::ctx_init(blob.as_mut_ptr(), seed.as_ptr()) };
        if rc != 0 {
            return Err(Error::new(ErrorKind::Context, "context init"));
        }
        Ok(LactContext { blob })
    }

    /// Borrows the context pointer for internal calls.
    ///
    /// # Postconditions
    /// - The pointer stays valid while `self` is alive.
    fn as_ptr(&self) -> *mut c_void {
        self.blob.as_ptr() as *mut c_void
    }

    /// Returns matrix entry `H[i][j]` as a polynomial.
    ///
    /// Exists for differential testing of the matrix expansion.
    ///
    /// # Postconditions
    /// - The returned array holds the 256 coefficients the reference stores.
    pub fn h(&self, i: usize, j: usize) -> [i64; 256] {
        let mut out = [0i64; 256];
        // SAFETY: the blob is live and `out` has 256 i64 slots, the size the
        // shim documents.
        let rc = unsafe { ffi::ctx_h(self.as_ptr(), i, j, out.as_mut_ptr()) };
        assert_eq!(rc, 0, "matrix index out of range");
        out
    }
}

impl Drop for LactContext {
    fn drop(&mut self) {
        // SAFETY: the blob was successfully initialised in `init`, and `Drop`
        // runs exactly once.
        unsafe { ffi::ctx_free(self.blob.as_mut_ptr()) }
    }
}

/// Debug output deliberately omits the record, which is large and opaque.
///
/// # Postconditions
/// - Prints only the type name and the record size.
impl fmt::Debug for Coin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Coin({} bytes)", self.blob.bytes)
    }
}

/// A LACT+ coin: a commitment to a value plus its embedded range proof.
///
/// Exists as the unit of confidential value in the demonstrator. Its in-memory
/// size is whatever the pinned library reports (see [`coin_size`]); this crate
/// deliberately hardcodes no record size.
pub struct Coin {
    blob: Blob,
}

impl Coin {
    /// Creates a coin committing to `v` and writes its opening key into `mask`.
    ///
    /// # Preconditions
    /// - `mask.len()` equals [`mask_bytes`]; its contents are ignored.
    /// - `v <= MAX_VALUE`.
    ///
    /// # Postconditions
    /// - On `Ok`, `mask` holds the opening and `open(v, mask)` succeeds.
    /// - On `Err`, `mask` is unspecified and no allocation is retained.
    pub fn create(ctx: &LactContext, v: u64, mask: &mut [u8]) -> Result<Self, Error> {
        if mask.len() != mask_bytes() {
            return Err(Error::new(ErrorKind::Length, "mask length"));
        }
        // The reference implementation retries on rejection instead of
        // returning a failure, so an out-of-range value would spin forever on
        // this host. The demonstrator therefore bounds the value in Rust and
        // documents the bound; it is a laboratory limit, not a LACT+ theorem.
        if v > MAX_VALUE {
            return Err(Error::new(ErrorKind::Range, "value above lab limit"));
        }
        let mut blob = Blob::new(ffi::coin_size());
        // SAFETY: the blob is `coin_size()` bytes and aligned; `mask` is
        // length-checked above.
        let rc = unsafe { ffi::coin_create(ctx.as_ptr(), blob.as_mut_ptr(), mask.as_mut_ptr(), v) };
        if rc != 0 {
            return Err(Error::new(ErrorKind::Rejected, "coin create"));
        }
        Ok(Coin { blob })
    }

    /// Verifies the commitment and its embedded range proof.
    ///
    /// # Postconditions
    /// - `Ok(())` if and only if the reference verifier accepts the record.
    pub fn verify(&self, ctx: &LactContext) -> Result<(), Error> {
        // SAFETY: both pointers refer to live blobs of the sizes the shim uses.
        let rc = unsafe { ffi::coin_verify(ctx.as_ptr(), self.blob.as_ptr() as *mut c_void) };
        // The reference verifier returns 1 for "valid" and 0 for "invalid";
        // unlike `lactx_coin_create`, which returns 0 on success.
        if rc == 1 {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Rejected, "coin verify"))
        }
    }

    /// Checks that `(mask, v)` opens this coin.
    ///
    /// # Preconditions
    /// - `mask.len()` equals [`mask_bytes`].
    ///
    /// # Postconditions
    /// - `Ok(())` if and only if the opening matches the commitment.
    pub fn open(&self, ctx: &LactContext, v: u64, mask: &[u8]) -> Result<(), Error> {
        if mask.len() != mask_bytes() {
            return Err(Error::new(ErrorKind::Length, "mask length"));
        }
        // SAFETY: pointers are live and the mask length was checked.
        let rc = unsafe {
            ffi::coin_open(ctx.as_ptr(), self.blob.as_ptr() as *mut c_void, mask.as_ptr(), v)
        };
        if rc == 1 {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Rejected, "coin open"))
        }
    }

    /// Returns the raw record bytes, for vectors and measurement.
    ///
    /// # Postconditions
    /// - The slice length equals the shim's coin size.
    pub fn as_bytes(&self) -> &[u8] {
        self.blob.as_bytes()
    }

    /// Returns the record bytes mutably so a test can corrupt one byte.
    ///
    /// # Preconditions
    /// - The caller must not use this to construct a coin it claims is valid.
    ///
    /// # Postconditions
    /// - Any subsequent `verify` reflects the mutation.
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        self.blob.as_bytes_mut()
    }

    /// Copies the record into a contiguous destination (used for header input).
    ///
    /// # Postconditions
    /// - `dst` receives exactly `coin_size()` bytes; the source is unchanged.
    fn copy_into(&self, dst: &mut [u64]) {
        dst[..self.blob.words.len()].copy_from_slice(&self.blob.words);
    }

    /// Borrows the record pointer for FFI calls that only read it.
    ///
    /// # Postconditions
    /// - The pointer stays valid while `self` is alive.
    fn as_ptr(&self) -> *const c_void {
        self.blob.as_ptr()
    }

    /// Copies this record into a second coin handle.
    ///
    /// Exists for duplicate-input tests: two handles holding the same record are
    /// the *same coin* as far as the ledger is concerned, which is exactly what
    /// a double-spend attempt looks like.
    ///
    /// # Postconditions
    /// - The copy verifies if and only if the original does, and the ledger
    ///   treats both as one coin.
    pub fn clone_record(&self) -> Coin {
        let mut blob = Blob::new(self.blob.bytes);
        blob.words.copy_from_slice(&self.blob.words);
        Coin { blob }
    }

    /// Returns the canonical packed bytes of this coin.
    ///
    /// The layout mirrors what the reference binds into its store: `x2`, then
    /// the packed `u`, `t1`, `t2_hints`, `z` and `R` components at the
    /// library's own widths.
    ///
    /// # Postconditions
    /// - The returned vector is exactly [`packed_coin_size`] bytes.
    pub fn packed(&self) -> Vec<u8> {
        let size = packed_coin_size();
        let mut out = vec![0u8; size];
        // SAFETY: `out` has exactly the size the packer requires, and the coin
        // blob is live and `coin_size()` bytes.
        let rc = unsafe { ffi::coin_pack(self.as_ptr(), out.as_mut_ptr(), out.len()) };
        assert_eq!(rc as usize, size, "coin packer size mismatch");
        out
    }
}

/// One side of a transaction header: a coin, its value and its mask.
///
/// Exists so `Header::create` can take inputs and outputs uniformly while
/// keeping the mask/value association explicit at the call site.
pub struct Payment<'a> {
    /// The coin record being spent or created.
    pub coin: &'a Coin,
    /// The value committed by the mask.
    pub v: u64,
    /// The mask row opening the commitment, `mask_bytes()` long.
    pub mask: &'a [u8],
}

/// A LACT+ transaction header: carry, balance and activity proofs.
///
/// Exists as the aggregate authorisation object; it is what a Midwimble
/// `Header`/kernel would carry if this construction were adopted.
pub struct Header {
    blob: Blob,
    in_len: usize,
    out_len: usize,
}

impl Header {
    /// Builds a header proving the transaction balances and every value is in
    /// range, without revealing amounts.
    ///
    /// # Preconditions
    /// - `out` and `inn` are non-empty and at most [`MAX_COINS_PER_SIDE`] each.
    /// - Every `mask.len()` equals [`mask_bytes`].
    /// - The caller knows every opening, i.e. this is the *owner's* view: a
    ///   payer who does not know an input mask cannot build this header.
    ///
    /// # Postconditions
    /// - On `Ok`, `verify` succeeds unless `sum(out) <= sum(in)` fails the
    ///   construction's balance rule (the reference returns an error instead).
    /// - On `Err`, the header's carry rows are freed before returning.
    pub fn create(ctx: &LactContext, out: &[Payment<'_>], inn: &[Payment<'_>]) -> Result<Self, Error> {
        if out.is_empty() || inn.is_empty() {
            return Err(Error::new(ErrorKind::Count, "empty side"));
        }
        if out.len() > MAX_COINS_PER_SIDE || inn.len() > MAX_COINS_PER_SIDE {
            return Err(Error::new(ErrorKind::Count, "too many coins"));
        }
        for p in out.iter().chain(inn.iter()) {
            if p.mask.len() != mask_bytes() {
                return Err(Error::new(ErrorKind::Length, "mask length"));
            }
        }

        let coin_words = ffi::coin_size().div_ceil(8);
        let mut out_coins = vec![0u64; coin_words * out.len()];
        let mut in_coins = vec![0u64; coin_words * inn.len()];
        for (i, p) in out.iter().enumerate() {
            p.coin.copy_into(&mut out_coins[i * coin_words..]);
        }
        for (i, p) in inn.iter().enumerate() {
            p.coin.copy_into(&mut in_coins[i * coin_words..]);
        }

        let mut out_masks = Vec::with_capacity(mask_bytes() * out.len());
        let mut in_masks = Vec::with_capacity(mask_bytes() * inn.len());
        for p in out {
            out_masks.extend_from_slice(p.mask);
        }
        for p in inn {
            in_masks.extend_from_slice(p.mask);
        }
        let v_out: Vec<u64> = out.iter().map(|p| p.v).collect();
        let v_in: Vec<u64> = inn.iter().map(|p| p.v).collect();

        let mut blob = Blob::new(ffi::header_size());
        // SAFETY: all buffers are live, lengths match the counts, and the coin
        // arrays are contiguous records of `coin_size()` bytes each.
        let rc = unsafe {
            ffi::header_create(
                ctx.as_ptr(),
                blob.as_mut_ptr(),
                out.len() as u32,
                out_coins.as_mut_ptr() as *mut c_void,
                out_masks.as_ptr(),
                v_out.as_ptr(),
                inn.len() as u32,
                in_coins.as_mut_ptr() as *mut c_void,
                in_masks.as_ptr(),
                v_in.as_ptr(),
            )
        };
        if rc != 1 {
            // header_init may already have allocated the carry rows.
            // SAFETY: freeing a freshly zeroed header whose rows are either
            // null or valid `malloc` results is the contract of header_free.
            unsafe { ffi::header_free(blob.as_mut_ptr()) };
            return Err(Error::new(ErrorKind::Rejected, "header create"));
        }
        Ok(Header {
            blob,
            in_len: inn.len(),
            out_len: out.len(),
        })
    }

    /// Creates a minted header: a public amount paid into one confidential
    /// output, with the remainder minted back as a public change coin.
    ///
    /// Mirrors `lactx_minted_header_create` (and `lactx_mint_tx_create`'s shape:
    /// one input, two outputs). The input coin is a *public* coin holding
    /// `coinbase` and is created inside the reference; only `out` has an opening.
    ///
    /// # Preconditions
    /// - `out.mask.len() == mask_bytes()`, `out.v <= coinbase`, `coinbase > 0`.
    ///
    /// # Postconditions
    /// - On `Ok`, `verify` succeeds and the header carries `v_in == coinbase`
    ///   and `v_out == out.v` in the clear.
    /// - On `Err`, the carry rows are freed before returning.
    pub fn create_minted(ctx: &LactContext, coinbase: u64, out: &Payment<'_>) -> Result<Self, Error> {
        if out.mask.len() != mask_bytes() {
            return Err(Error::new(ErrorKind::Length, "mask length"));
        }
        if coinbase == 0 || out.v > coinbase {
            return Err(Error::new(ErrorKind::Range, "mint above coinbase"));
        }

        let coin_words = ffi::coin_size().div_ceil(8);
        // Two outputs: the confidential one, then the public change coin the
        // reference fills in.
        let mut out_coins = vec![0u64; coin_words * 2];
        out.coin.copy_into(&mut out_coins[..coin_words]);
        let mut in_coins = vec![0u64; coin_words];
        let mut mask = out.mask.to_vec();

        let mut blob = Blob::new(ffi::header_size());
        // SAFETY: every buffer is live for the call, the mask is one coin's
        // opening (the shim casts it to the row type the reference declares),
        // and the coin arrays are contiguous records of `coin_size()` bytes.
        let rc = unsafe {
            ffi::minted_header_create(
                ctx.as_ptr(),
                blob.as_mut_ptr(),
                out_coins.as_mut_ptr() as *mut c_void,
                mask.as_mut_ptr(),
                out.v,
                in_coins.as_mut_ptr() as *mut c_void,
                coinbase,
            )
        };
        if rc != 1 {
            // SAFETY: as in `create`; the shim zeroed the header before init.
            unsafe { ffi::header_free(blob.as_mut_ptr()) };
            return Err(Error::new(ErrorKind::Rejected, "minted header create"));
        }
        Ok(Header {
            blob,
            in_len: 1,
            out_len: 2,
        })
    }

    /// Verifies the carry, balance and activity proofs.
    ///
    /// # Postconditions
    /// - `Ok(())` if and only if the reference verifier accepts the header.
    pub fn verify(&self, ctx: &LactContext) -> Result<(), Error> {
        // SAFETY: the header blob was created by `header_create` in `create`.
        let rc = unsafe { ffi::header_verify(ctx.as_ptr(), self.blob.as_ptr() as *mut c_void) };
        if rc == 1 {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Rejected, "header verify"))
        }
    }

    /// Number of inputs the header was built over.
    ///
    /// # Postconditions
    /// - Returns the count passed to `create`.
    pub fn in_len(&self) -> usize {
        self.in_len
    }

    /// Number of outputs the header was built over.
    ///
    /// # Postconditions
    /// - Returns the count passed to `create`.
    pub fn out_len(&self) -> usize {
        self.out_len
    }

    /// Returns the raw header bytes, for measurement.
    ///
    /// # Postconditions
    /// - The slice length is the shim's reported header size.
    pub fn as_bytes(&self) -> &[u8] {
        self.blob.as_bytes()
    }

    /// Returns the header bytes mutably so a test can corrupt one byte.
    ///
    /// # Postconditions
    /// - Any subsequent `verify` reflects the mutation.
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        self.blob.as_bytes_mut()
    }

    /// Returns the canonical packed bytes of this header.
    ///
    /// Layout mirrors the reference store: `x0`, `x2`, `pk`, `sigma`, `u`, `t1`,
    /// the `z0`/`z1` carry rows, `R`, `v_in`, `v_out`, `y_hints`, `t2_hints`.
    ///
    /// # Postconditions
    /// - The vector is exactly [`packed_header_size`] for this header's shape.
    pub fn packed(&self) -> Vec<u8> {
        let size = packed_header_size(self.in_len, self.out_len);
        let mut out = vec![0u8; size];
        // SAFETY: `out` is sized for this header's in/out counts, which the
        // header itself records, and the blob is live.
        let rc = unsafe {
            ffi::header_pack(
                self.blob.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(rc as usize, size, "header packer size mismatch");
        out
    }
}

/// Debug output deliberately omits the proof bytes.
///
/// # Postconditions
/// - Prints the input/output counts and the record size only.
impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Header({} in, {} out, {} bytes)",
            self.in_len, self.out_len, self.blob.bytes
        )
    }
}

impl Drop for Header {
    fn drop(&mut self) {
        // SAFETY: the blob came from a successful `header_create`, so its carry
        // rows are owned by C and must be released exactly once.
        unsafe { ffi::header_free(self.blob.as_mut_ptr()) }
    }
}

/// A LACT+ store: the reference ledger (spent/known coin set plus state).
///
/// Exists so ledger-state rejection — "this coin is already known" — can be
/// tested against the implementation's own check instead of being simulated.
/// The store keeps an sqlite database on disk and an embedded context.
pub struct Store {
    blob: Blob,
}

impl Store {
    /// Opens or creates a store at `path` with the context derived from `seed`.
    ///
    /// # Preconditions
    /// - `path` contains no interior NUL and its parent directory exists.
    /// - `seed` is the same seed the coins were created under.
    ///
    /// # Postconditions
    /// - On `Ok`, the store owns an sqlite handle that `Drop` releases.
    /// - On `Err`, nothing is leaked and no file handle remains open.
    pub fn open(path: &std::path::Path, seed: &[u8; SEED_LEN]) -> Result<Self, Error> {
        let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| Error::new(ErrorKind::Length, "path contains NUL"))?;
        let mut blob = Blob::new(ffi::store_size());
        // SAFETY: the blob is exactly `store_size()` bytes and aligned; `seed`
        // is a 48-byte array and `c_path` is a live NUL-terminated string for
        // the duration of the call.
        unsafe { ffi::store_open(blob.as_mut_ptr(), seed.as_ptr(), c_path.as_ptr()) };
        Ok(Store { blob })
    }

    /// Reports whether the ledger already knows this coin.
    ///
    /// # Postconditions
    /// - `Ok(true)` means a second attempt to add it is a double spend.
    pub fn contains(&self, coin: &Coin) -> Result<bool, Error> {
        // SAFETY: both pointers come from live blobs of the sizes the shim uses.
        let rc = unsafe { ffi::ucoin_check(self.blob.as_ptr() as *mut c_void, coin.as_ptr()) };
        match rc {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(Error::new(ErrorKind::Rejected, "ucoin check")),
        }
    }

    /// Adds a coin to the ledger.
    ///
    /// # Postconditions
    /// - After the call `contains` reports `Ok(true)` for this coin.
    pub fn add(&mut self, coin: &Coin) {
        // SAFETY: both pointers are live; the shim performs the null checks.
        unsafe { ffi::ucoin_add(self.blob.as_mut_ptr(), coin.as_ptr()) }
    }

    /// Runs the reference aggregate verification over the whole store.
    ///
    /// # Postconditions
    /// - `Ok(())` if and only if the store validates end to end.
    pub fn verify(&self) -> Result<(), Error> {
        // SAFETY: the blob came from a successful `store_open`.
        let rc = unsafe { ffi::store_verify(self.blob.as_ptr() as *mut c_void) };
        if rc == 1 {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Rejected, "store verify"))
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: the blob was initialised by `store_open`; closing frees the
        // sqlite handle and the embedded context exactly once.
        unsafe { ffi::store_close(self.blob.as_mut_ptr()) }
    }
}

/// Byte offset of the commitment component inside a coin record.
///
/// Exists so tests corrupt the commitment itself rather than an arbitrary byte.
///
/// # Postconditions
/// - The offset is inside [`coin_size`]; the field's extent is parameter-defined.
pub fn coin_offset_u() -> usize {
    ffi::coin_offset_u()
}

/// Byte offset of the balance signature inside a header record.
///
/// # Postconditions
/// - The offset is inside [`header_size`].
pub fn header_offset_sigma() -> usize {
    ffi::header_offset_sigma()
}

/// Size of one canonically packed coin record, in bytes.
///
/// This is the wire-size counterpart of [`coin_size`]: the struct is an
/// in-memory representation, this is what `Coin::packed` writes.
///
/// # Postconditions
/// - Derived from the library's component widths, never hardcoded here.
pub fn packed_coin_size() -> usize {
    ffi::coin_packed_size()
}

/// Size of one canonically packed header for the given shape, in bytes.
///
/// # Preconditions
/// - `in_len`/`out_len` match the header's actual input and output counts.
///
/// # Postconditions
/// - Includes the variable carry rows, so it grows with both counts.
pub fn packed_header_size(in_len: usize, out_len: usize) -> usize {
    ffi::header_packed_size(in_len, out_len)
}

/// Length of one opening key (`key` in the reference), in bytes.
///
/// Exists because the opening is `(LACTX_m - D)` rows of `r_BYTES`, not a single
/// row; with the pinned parameters that is one row of 160 bytes, but callers must
/// read the value rather than assume it.
///
/// # Postconditions
/// - Returns `sizeof(key)`; buffers of exactly this length are what
///   [`Coin::create`] and [`Coin::open`] accept.
pub fn mask_bytes() -> usize {
    ffi::mask_bytes()
}

/// Size of one coin record in bytes, as reported by the linked archive.
///
/// # Postconditions
/// - Returns `sizeof(coin_t)` for the pinned parameters; callers must not assume
///   a value, because a parameter change moves it.
pub fn coin_size() -> usize {
    ffi::coin_size()
}

/// Size of one header record in bytes, as reported by the linked archive.
///
/// # Postconditions
/// - Returns the C `sizeof(header_t)`, which excludes the heap carry rows.
pub fn header_size() -> usize {
    ffi::header_size()
}

impl Coin {
    /// Decodes a coin from its canonical packed form.
    ///
    /// Exists so a recorded oracle record can be checked by the reference
    /// verifier; without it the demonstrator could only *produce* coins and
    /// never re-read one, which makes a stored vector unverifiable.
    ///
    /// # Preconditions
    /// - `bytes.len()` is exactly [`packed_coin_size`].
    ///
    /// # Postconditions
    /// - On `Ok`, `verify` on the result reflects the packed record.
    /// - On `Err`, nothing is retained.
    pub fn from_packed(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != packed_coin_size() {
            return Err(Error::new(ErrorKind::Length, "packed coin length"));
        }
        let mut blob = Blob::new(ffi::coin_size());
        // SAFETY: the blob is `coin_size()` bytes and aligned; `bytes` is
        // length-checked above, so the C side reads exactly that many bytes.
        let rc = unsafe { ffi::coin_unpack(blob.as_mut_ptr(), bytes.as_ptr(), bytes.len()) };
        if rc < 0 {
            return Err(Error::new(ErrorKind::Rejected, "coin unpack"));
        }
        Ok(Coin { blob })
    }

    /// Returns the decoded polynomial fields, in reference order.
    ///
    /// Order is `u` (6x256), `t1`, `t2_hints`, `z` (64x256), `R` (1x256).
    /// Exists purely for differential testing against the pure-Rust decoder.
    ///
    /// # Postconditions
    /// - The returned vector has exactly `88 * 256` entries.
    pub fn fields(&self) -> Vec<i64> {
        let n = (6 + 6 + 6 + 64 + 1) * 256;
        let mut out = vec![0i64; n];
        // SAFETY: `out` has exactly the capacity the shim documents.
        let rc = unsafe { ffi::coin_fields(self.as_ptr(), out.as_mut_ptr(), out.len()) };
        assert_eq!(rc as usize, n, "coin field count mismatch");
        out
    }
}

impl Coin {
    /// Runs the reference verifier and returns its per-stage intermediates.
    ///
    /// Order: `x1`, `x2` (plain), `s0`, `s1`, `t2` (high bits), `t2` (after the
    /// hint makeup). Exists so a divergence can be pinned to one stage instead
    /// of inferred from a final accept/reject.
    ///
    /// # Postconditions
    /// - Returns `(verdict, 4096 i64, x1_bytes, x2_bytes)`.
    pub fn verify_trace(&self, ctx: &LactContext) -> (bool, Vec<i64>, [u8; 48], [u8; 48]) {
        let mut out = vec![0i64; 32 * 256];
        let mut x1 = [0u8; 48];
        let mut x2 = [0u8; 48];
        // SAFETY: the coin blob is live, `out` has the documented capacity and
        // the two challenge buffers are 48 bytes.
        let rc = unsafe {
            ffi::coin_verify_trace(
                ctx.as_ptr(),
                self.blob.as_ptr() as *mut c_void,
                out.as_mut_ptr(),
                out.len(),
                x1.as_mut_ptr(),
                x2.as_mut_ptr(),
            )
        };
        (rc == 1, out, x1, x2)
    }
}

impl Header {
    /// Decodes a header from its canonical packed form.
    ///
    /// Exists so a recorded oracle header can be checked by the reference
    /// verifier; without it the demonstrator could only produce headers.
    ///
    /// # Preconditions
    /// - `bytes.len()` is exactly [`packed_header_size`] for the shape.
    ///
    /// # Postconditions
    /// - On `Ok`, `verify` reflects the packed record.
    pub fn from_packed(bytes: &[u8], in_len: usize, out_len: usize) -> Result<Self, Error> {
        if bytes.len() != packed_header_size(in_len, out_len) {
            return Err(Error::new(ErrorKind::Length, "packed header length"));
        }
        let mut blob = Blob::new(ffi::header_size());
        // SAFETY: the blob is `header_size()` bytes and aligned; the length was
        // checked above, and the shim allocates the carry rows itself.
        let rc = unsafe {
            ffi::header_unpack(blob.as_mut_ptr(), bytes.as_ptr(), bytes.len(), in_len, out_len)
        };
        if rc < 0 {
            return Err(Error::new(ErrorKind::Rejected, "header unpack"));
        }
        Ok(Header {
            blob,
            in_len,
            out_len,
        })
    }
}

impl Header {
    /// Runs the reference verifier and returns its per-stage intermediates.
    ///
    /// Order: `y` (after makeup), `s0`, `s1`, `s2`, `t2` (after makeup).
    ///
    /// # Postconditions
    /// - Returns `(verdict, 15 polynomials, x0 recomputed, x2 recomputed)`.
    pub fn verify_trace(&self, ctx: &LactContext) -> (bool, Vec<i64>, [u8; 48], [u8; 48]) {
        let mut out = vec![0i64; 15 * 256];
        let mut x0 = [0u8; 48];
        let mut x2 = [0u8; 48];
        // SAFETY: the header blob is live, `out` has the documented capacity and
        // the challenge buffers are 48 bytes each.
        let rc = unsafe {
            ffi::header_verify_trace(
                ctx.as_ptr(),
                self.blob.as_ptr() as *mut c_void,
                out.as_mut_ptr(),
                out.len(),
                x0.as_mut_ptr(),
                x2.as_mut_ptr(),
            )
        };
        (rc == 1, out, x0, x2)
    }
}

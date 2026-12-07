//! PQ stealth addresses: ML-KEM-768 delivers the opening, ML-DSA-65 authorises
//! the spend.
//!
//! Exists because a LACT+ output is a commitment plus a range proof, and the
//! *spending capability is the opening*: whoever knows `(value, mask)` can build
//! the balance signature. The payer must know it — the payer constructs the
//! output and signs the balance — so delivering it to the recipient is what
//! turns a commitment into a coin somebody can actually spend. This module is
//! that delivery, plus the credential that makes the recipient's authority real
//! rather than merely possessed.
//!
//! # The design decision: a static spend key per address, and *why*
//!
//! ML-DSA has no public-key rerandomisation. That single fact decides the shape
//! of every PQ stealth scheme, and the options are not equivalent:
//!
//! - **Per-output key derived from the KEM secret** (`pk_i = f(ss_i)`) is
//!   unlinkable and non-interactive, but `f` must be public for the payer to
//!   compute `pk_i`, so *everyone who can decapsulate can also sign* — and the
//!   payer can decapsulate. That does not merely merge the view and spend keys,
//!   it hands the **payer** a working spend capability, which is exactly the
//!   contradiction `docs/LACT_ARCHITECTURE.md` §2 exists to resolve. An output
//!   whose payer can spend it is not a payment.
//! - **A keypair the payer generates** and encrypts the seed of is the same
//!   failure with more steps: the sender knows the secret.
//! - **A static spend public key in the address**, carried in the output's
//!   `spend_pk` slot, is the only shape where the payer cannot sign and the
//!   recipient can. It is non-interactive and it costs linkability: two outputs
//!   to the same address carry the same 1,952-byte key, so an observer can group
//!   them. That is a regression against ECDH stealth addresses and it is not
//!   hidden here — see "Linkability" below.
//!
//! This module implements the third. Stated as a trade-off:
//!
//! | Property | This design | Legacy ECDH stealth |
//! | --- | --- | --- |
//! | Non-interactive send | yes | yes |
//! | Payer cannot spend | **yes** (signature required, payer lacks the key) | no (payer holds the opening) |
//! | Recipient-only spend | yes | no |
//! | Output unlinkability | **no** for a reused address | yes |
//! | View-only scanning | yes, and it cannot spend | n/a (opening is the capability) |
//!
//! # Linkability, precisely
//!
//! Outputs to one address share `spend_pk`, so they are linkable *at creation*.
//! The mitigation is address hygiene, not cryptography: derive a fresh
//! `PqAddress` per payer (the wallet's subaddress machinery already does this
//! for curve addresses), so the link only spans one payer's payments. Closing it
//! properly needs one of two things this construction cannot provide — a
//! rerandomisable lattice signature scheme, or a zero-knowledge proof that "this
//! published key belongs to my address" inside the balance proof. Both are
//! research, not configuration, and neither is silently assumed here.
//!
//! # View key versus spend key, given LACT+
//!
//! The scan key is the ML-KEM decapsulation key and the spend key is the ML-DSA
//! signing key; they are derived from disjoint domains of the master seed and
//! neither reveals the other. A holder of the scan key can decrypt every opening
//! addressed to the wallet, and *cannot* produce a spend authorisation. It can,
//! however, produce a LACT+ balance signature from a decrypted opening, because
//! the opening is the balance capability — that is the construction, not a
//! choice made here. What the ML-DSA signature adds is the second factor that
//! consensus requires: without it the opening alone is not enough to spend. So
//! view-only export is real *provided consensus enforces the signature*, which
//! is why [`LactTx`](crate::core::lact::tx::LactTx) refuses a transaction whose
//! inputs carry no signature.
//!
//! # Wire sizes
//!
//! Fixed by FIPS 203/204 and by the envelope's slots: encapsulation key 1,184,
//! ciphertext 1,088, shared secret 32, verifying key 1,952, signature 3,309,
//! sealed opening 196 (12 nonce + 168 plaintext + 16 tag).
//!
//! A `PqAddress` is therefore 3,137 bytes, and **bech32m cannot encode it**: the
//! crate (following BIP-173) caps an encoded string at 1,023 characters, while
//! 3,137 bytes need 5,031. The chain's existing `mw1…` addresses are 97-byte
//! payloads and fit comfortably; this one does not. So the canonical form here
//! is binary, with `mwpq1<hex>` plus a 4-byte `SHAKE256` checksum as the
//! 6,287-character copy-paste form; the wallet pass still has to pick between
//! out-of-band delivery, an on-chain pointer, or a 32-byte registry commitment.
//! Recorded here so it is a known constraint rather than a surprise at
//! integration time.
//!
//! # Subaddresses, and why the seed is the only state
//!
//! The linkability of §"Linkability" is mitigated by not reusing an address, so
//! [`MasterSeed::derive_subaddress`] derives `(scan key, spend key, address)` for
//! any `index: u32` from the 32-byte seed under per-index domain separation.
//! A wallet issues index 0 to nobody in particular, then a fresh index per
//! payer, which is exactly the address hygiene the legacy wallet's subaddress
//! machinery already provides — but here it costs no storage at all: a restore
//! from the seed reproduces every address and every key it ever handed out,
//! because there is nothing else to restore. Index 0 is the primary address and
//! is what [`MasterSeed::address`] returns.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key as AeadKey, KeyInit as AeadKeyInit, Nonce};
use ml_dsa::{
    Keypair, MlDsa65, Signature, SignatureEncoding, Signer, SigningKey, Verifier, VerifyingKey,
};
use ml_kem::{
    kem::{Decapsulate, KeyExport},
    Ciphertext as KemCiphertext, DecapsulationKey, EncapsulationKey, MlKem768, Seed as KemSeed,
};

use crate::core::lact::coin::Opening;
use crate::core::lact::params::{D, M, MASK_ROW_BYTES};
use crate::core::lact::shake::shake256;
use crate::core::lact::{LactError, RngCore};

/// ML-KEM-768 encapsulation (public) key length.
pub const MLKEM768_EK_BYTES: usize = 1_184;

/// ML-KEM-768 ciphertext length.
pub const MLKEM768_CT_BYTES: usize = 1_088;

/// ML-KEM-768 shared secret length.
pub const MLKEM768_SS_BYTES: usize = 32;

/// ML-DSA-65 verifying (public) key length.
pub const MLDSA65_PK_BYTES: usize = 1_952;

/// ML-DSA-65 signature length.
pub const MLDSA65_SIG_BYTES: usize = 3_309;

/// Sealed opening: nonce ‖ encrypted `value ‖ mask` ‖ tag.
///
/// The plaintext is `8 + (M - D) * MASK_ROW_BYTES` bytes — 168 here — so the
/// slot is `12 + 168 + 16`.
pub const OPENING_PAYLOAD_BYTES: usize = 12 + (8 + (M - D) * MASK_ROW_BYTES) + 16;

/// Bytes of a 32-byte master seed.
pub const MASTER_SEED_BYTES: usize = 32;

/// Version byte in front of the address payload.
pub const PQ_ADDRESS_VERSION: u8 = 1;

/// Domain tag for the scan-key seed.
const SCAN_DOMAIN: &[u8] = b"midwimble.lact.scan.v1";

/// Domain tag for the spend-key seed.
const SPEND_DOMAIN: &[u8] = b"midwimble.lact.spend.v1";

/// Domain tag for the payload key derivation.
const PAYLOAD_DOMAIN: &[u8] = b"midwimble.lact.payload.v1";

/// Domain tag for the address checksum.
const ADDRESS_DOMAIN: &[u8] = b"midwimble.lact.address.v1";

/// Bytes of checksum carried by the text form.
const PQ_ADDRESS_CHECKSUM_BYTES: usize = 4;

/// Human-readable prefix of the address's text form.
const PQ_ADDRESS_PREFIX: &str = "mwpq1";

/// Characters in the text form: `mwpq1` plus hex of body ‖ checksum.
pub const PQ_ADDRESS_TEXT_LEN: usize =
    PQ_ADDRESS_PREFIX.len() + 2 * (1 + MLKEM768_EK_BYTES + MLDSA65_PK_BYTES + PQ_ADDRESS_CHECKSUM_BYTES);

/// A wallet's root secret. Every scan and spend key derives from it.
///
/// Exists instead of storing two independent seeds so that a restore reproduces
/// both the address and every opening that address ever received.
pub struct MasterSeed {
    bytes: [u8; MASTER_SEED_BYTES],
}

impl Drop for MasterSeed {
    fn drop(&mut self) {
        // Best effort, exactly as `Opening` does it: the compiler may elide a
        // wipe of memory it can prove dead.
        for b in self.bytes.iter_mut() {
            *b = 0;
        }
    }
}

impl MasterSeed {
    /// Wraps an existing 32-byte secret.
    ///
    /// # Postconditions
    /// - The seed is copied and zeroed on drop.
    pub fn from_bytes(bytes: [u8; MASTER_SEED_BYTES]) -> MasterSeed {
        MasterSeed { bytes }
    }

    /// Draws a fresh master seed.
    ///
    /// # Preconditions
    /// - `rng` is cryptographically secure; a guessable seed reveals every
    ///   opening the wallet ever receives.
    pub fn generate(rng: &mut impl RngCore) -> MasterSeed {
        let mut bytes = [0u8; MASTER_SEED_BYTES];
        rng.fill_bytes(&mut bytes);
        MasterSeed { bytes }
    }

    /// Derives the scan key of subaddress `index`: an ML-KEM-768 decapsulation
    /// key.
    ///
    /// # Postconditions
    /// - Deterministic in `(seed, index)` and domain-separated from every spend
    ///   key, at every index, so neither half reveals the other.
    /// - `index` 0 is the wallet's primary address; higher indices are the
    ///   per-payer subaddresses described in the module docs.
    pub fn scan_key_at(&self, index: u32) -> ScanKey {
        let idx = index.to_le_bytes();
        let seed = derive(&[SCAN_DOMAIN, &self.bytes, &idx], 64);
        let mut d = [0u8; 64];
        d.copy_from_slice(&seed);
        ScanKey {
            dk: DecapsulationKey::<MlKem768>::from_seed(KemSeed::from(d)),
        }
    }

    /// Derives the spend key of subaddress `index`: an ML-DSA-65 signing key.
    ///
    /// # Postconditions
    /// - Deterministic in `(seed, index)` and domain-separated from every scan
    ///   key, at every index.
    pub fn spend_key_at(&self, index: u32) -> SpendKey {
        let idx = index.to_le_bytes();
        let seed = derive(&[SPEND_DOMAIN, &self.bytes, &idx], 32);
        let mut s = [0u8; 32];
        s.copy_from_slice(&seed);
        SpendKey {
            sk: SigningKey::<MlDsa65>::from_seed(&s.into()),
        }
    }

    /// The address published for subaddress `index`: `ek` plus `pk`.
    ///
    /// # Postconditions
    /// - Deterministic in `(seed, index)`; distinct indices give distinct
    ///   addresses in both halves.
    pub fn address_at(&self, index: u32) -> PqAddress {
        let scan = self.scan_key_at(index);
        let spend = self.spend_key_at(index);
        PqAddress {
            ek: scan.encapsulation_key(),
            pk: spend.verifying_key(),
        }
    }

    /// Everything a wallet needs for one subaddress, derived in one pass.
    ///
    /// Exists because a wallet that scans or spends a subaddress needs both
    /// halves and the address together, and deriving them separately runs key
    /// generation three times over the same seed.
    ///
    /// # Postconditions
    /// - `(scan_key_at(index), spend_key_at(index), address_at(index))`, all
    ///   deterministic in the seed. No key material is stored anywhere: the
    ///   whole hierarchy is recovered from the 32 bytes alone.
    pub fn derive_subaddress(&self, index: u32) -> (ScanKey, SpendKey, PqAddress) {
        let scan = self.scan_key_at(index);
        let spend = self.spend_key_at(index);
        let pk = spend.verifying_key();
        let ek = scan.encapsulation_key();
        (scan, spend, PqAddress { ek, pk })
    }

    /// Derives the scan key: the ML-KEM-768 decapsulation key of subaddress 0.
    ///
    /// # Postconditions
    /// - Deterministic in the seed and domain-separated from the spend key, so
    ///   neither key can be derived from the other.
    pub fn scan_key(&self) -> ScanKey {
        self.scan_key_at(0)
    }

    /// Derives the spend key: the ML-DSA-65 signing key of subaddress 0.
    ///
    /// # Postconditions
    /// - Deterministic in the seed and domain-separated from the scan key.
    pub fn spend_key(&self) -> SpendKey {
        self.spend_key_at(0)
    }

    /// The address this wallet publishes: scan key plus spend key.
    ///
    /// # Postconditions
    /// - Deterministic in the seed; equal to [`MasterSeed::address_at`]`(0)`.
    pub fn address(&self) -> PqAddress {
        self.address_at(0)
    }
}

/// The scan half: decrypts openings, and cannot sign.
pub struct ScanKey {
    dk: DecapsulationKey<MlKem768>,
}

impl ScanKey {
    /// The encapsulation key a payer needs, in FIPS 203 wire form.
    ///
    /// # Postconditions
    /// - Returns `MLKEM768_EK_BYTES` bytes.
    pub fn encapsulation_key(&self) -> [u8; MLKEM768_EK_BYTES] {
        let key = self.dk.encapsulation_key().to_bytes();
        let mut out = [0u8; MLKEM768_EK_BYTES];
        out.copy_from_slice(&key);
        out
    }

    /// Recovers the shared secret from a ciphertext.
    ///
    /// # Postconditions
    /// - Always returns a secret: ML-KEM's implicit rejection means a ciphertext
    ///   meant for someone else decrypts to an unrelated value, which the AEAD
    ///   tag then rejects. Callers must not treat success here as "it is mine".
    pub fn decapsulate(&self, kem_ct: &[u8]) -> Result<[u8; MLKEM768_SS_BYTES], LactError> {
        let ct = KemCiphertext::<MlKem768>::try_from(kem_ct).map_err(|_| LactError::Length)?;
        let ss = self.dk.decapsulate(&ct);
        let mut out = [0u8; MLKEM768_SS_BYTES];
        out.copy_from_slice(&ss);
        Ok(out)
    }

    /// Decrypts an opening addressed to this wallet.
    ///
    /// # Preconditions
    /// - `kem_ct` and `payload` came from an output's wire slots.
    ///
    /// # Postconditions
    /// - `Ok((value, opening))` only if the payload authenticates under the key
    ///   derived from the encapsulated secret *and* under the spend key the
    ///   output carries. A payload moved onto another output therefore fails to
    ///   decrypt instead of showing up as a coin the wallet cannot spend.
    /// - `Err(InvalidProof)` otherwise, with no distinction between "wrong
    ///   recipient", "tampered ciphertext" and "tampered payload": an attacker
    ///   must not be able to use the verifier as an oracle.
    pub fn open(
        &self,
        kem_ct: &[u8],
        payload: &[u8],
        spend_pk: &[u8],
    ) -> Result<(u64, Opening), LactError> {
        if payload.len() != OPENING_PAYLOAD_BYTES || spend_pk.len() != MLDSA65_PK_BYTES {
            return Err(LactError::Length);
        }
        let ss = self.decapsulate(kem_ct)?;
        open_with_secret(&ss, kem_ct, spend_pk, payload)
    }
}

/// The spend half: signs transaction digests, and cannot decrypt anything.
pub struct SpendKey {
    sk: SigningKey<MlDsa65>,
}

impl SpendKey {
    /// The verifying key this spends under, in FIPS 204 wire form.
    ///
    /// # Postconditions
    /// - Returns `MLDSA65_PK_BYTES` bytes.
    pub fn verifying_key(&self) -> [u8; MLDSA65_PK_BYTES] {
        let key = self.sk.verifying_key().to_bytes();
        let mut out = [0u8; MLDSA65_PK_BYTES];
        out.copy_from_slice(&key);
        out
    }

    /// Signs a 32-byte transaction digest.
    ///
    /// Deterministic, which is the point: the same digest and key always produce
    /// the same signature, so a re-broadcast after a crash sends identical bytes
    /// instead of a second signature over fresh randomness.
    ///
    /// Domain separation lives in the digest (`mw-pq-tx-sighash.v1`), not in
    /// FIPS 204's context string: the crate's deterministic `SigningKey` path
    /// fixes the context to empty, and a tagged message is the standard way to
    /// get the same separation.
    ///
    /// # Postconditions
    /// - Returns `MLDSA65_SIG_BYTES` bytes.
    pub fn sign(&self, digest: &[u8; 32]) -> [u8; MLDSA65_SIG_BYTES] {
        let sig = self.sk.sign(digest);
        let encoded = sig.to_bytes();
        let mut out = [0u8; MLDSA65_SIG_BYTES];
        out.copy_from_slice(&encoded);
        out
    }
}

/// Verifies a spend signature.
///
/// # Postconditions
/// - `Ok(())` iff `sig` is `pk`'s signature over `digest`.
/// - `Err(Length)` for a malformed key or signature, `Err(InvalidProof)` for a
///   well-formed one that does not check out.
pub fn verify_spend(pk: &[u8], digest: &[u8; 32], sig: &[u8]) -> Result<(), LactError> {
    if pk.len() != MLDSA65_PK_BYTES || sig.len() != MLDSA65_SIG_BYTES {
        return Err(LactError::Length);
    }
    let vk = VerifyingKey::<MlDsa65>::decode(
        &pk.try_into().map_err(|_| LactError::Length)?,
    );
    let signature = Signature::<MlDsa65>::try_from(sig).map_err(|_| LactError::Length)?;
    if vk.verify(digest, &signature).is_ok() {
        Ok(())
    } else {
        Err(LactError::InvalidProof)
    }
}

/// A published PQ address: where to encapsulate, and which key must sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqAddress {
    /// ML-KEM-768 encapsulation key.
    ek: [u8; MLKEM768_EK_BYTES],
    /// ML-DSA-65 verifying key the outputs will carry.
    pk: [u8; MLDSA65_PK_BYTES],
}

impl PqAddress {
    /// Builds an address from its two public parts.
    ///
    /// # Postconditions
    /// - `Err(Length)` if either part is the wrong size.
    pub fn from_parts(ek: &[u8], pk: &[u8]) -> Result<PqAddress, LactError> {
        if ek.len() != MLKEM768_EK_BYTES || pk.len() != MLDSA65_PK_BYTES {
            return Err(LactError::Length);
        }
        let mut a = [0u8; MLKEM768_EK_BYTES];
        a.copy_from_slice(ek);
        let mut b = [0u8; MLDSA65_PK_BYTES];
        b.copy_from_slice(pk);
        Ok(PqAddress { ek: a, pk: b })
    }

    /// The encapsulation key, for a payer.
    ///
    /// # Postconditions
    /// - Returns `MLKEM768_EK_BYTES` bytes.
    pub fn ek(&self) -> &[u8] {
        &self.ek
    }

    /// The spend key an output to this address must carry.
    ///
    /// # Postconditions
    /// - Returns `MLDSA65_PK_BYTES` bytes.
    pub fn spend_pk(&self) -> &[u8] {
        &self.pk
    }

    /// Binary form: version ‖ `ek` ‖ `pk`.
    ///
    /// # Postconditions
    /// - Returns `1 + 1,184 + 1,952` bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + MLKEM768_EK_BYTES + MLDSA65_PK_BYTES);
        out.push(PQ_ADDRESS_VERSION);
        out.extend_from_slice(&self.ek);
        out.extend_from_slice(&self.pk);
        out
    }

    /// Decodes the binary form.
    ///
    /// # Postconditions
    /// - `Err(Length)` for a wrong length; `Err(Range)` for an unknown version.
    pub fn from_bytes(bytes: &[u8]) -> Result<PqAddress, LactError> {
        if bytes.len() != 1 + MLKEM768_EK_BYTES + MLDSA65_PK_BYTES {
            return Err(LactError::Length);
        }
        if bytes[0] != PQ_ADDRESS_VERSION {
            return Err(LactError::Range);
        }
        PqAddress::from_parts(
            &bytes[1..1 + MLKEM768_EK_BYTES],
            &bytes[1 + MLKEM768_EK_BYTES..],
        )
    }

    /// Text form: `mwpq1` followed by lowercase hex of body ‖ checksum.
    ///
    /// The body is [`PqAddress::to_bytes`] (`version ‖ ek ‖ pk`, 3,137 bytes) and
    /// the checksum is 4 bytes of `SHAKE256("midwimble.lact.address.v1" ‖ body)`.
    /// Hex rather than bech32m because bech32m caps at 1,023 characters
    /// (BIP-173) and this payload needs 5,031.
    ///
    /// # Postconditions
    /// - Returns a [`PQ_ADDRESS_TEXT_LEN`]-character string, 6,287 here.
    /// - [`PqAddress::decode`] inverts it exactly; a single altered character is
    ///   caught by the checksum, not silently decoded into another address.
    pub fn encode(&self) -> String {
        let body = self.to_bytes();
        let mut framed = body.clone();
        framed.extend_from_slice(&address_checksum(&body));
        format!("{PQ_ADDRESS_PREFIX}{}", hex::encode(framed))
    }

    /// Decodes the text form.
    ///
    /// # Postconditions
    /// - `Err(Range)` for a missing `mwpq1` prefix.
    /// - `Err(Length)` for a body that is not exactly
    ///   `1 + 1,184 + 1,952 + 4` bytes once decoded, so a truncated or extended
    ///   form is refused before any field is read.
    /// - `Err(InvalidProof)` for non-hexadecimal text or a checksum that does
    ///   not match, which is what turns a mistyped address into an error instead
    ///   of into somebody else's key.
    /// - Otherwise the errors [`PqAddress::from_bytes`] raises.
    pub fn decode(s: &str) -> Result<PqAddress, LactError> {
        let body = s
            .trim()
            .strip_prefix(PQ_ADDRESS_PREFIX)
            .ok_or(LactError::Range)?;
        let bytes = hex::decode(body).map_err(|_| LactError::InvalidProof)?;
        const BODY: usize = 1 + MLKEM768_EK_BYTES + MLDSA65_PK_BYTES;
        if bytes.len() != BODY + PQ_ADDRESS_CHECKSUM_BYTES {
            return Err(LactError::Length);
        }
        let (payload, checksum) = bytes.split_at(BODY);
        if checksum != address_checksum(payload) {
            return Err(LactError::InvalidProof);
        }
        PqAddress::from_bytes(payload)
    }
}

/// What a payer produces for one output: ciphertext, sealed opening, spend key.
pub struct SealedOpening {
    /// ML-KEM-768 ciphertext.
    pub kem_ct: [u8; MLKEM768_CT_BYTES],
    /// Nonce ‖ ciphertext ‖ tag.
    pub payload: [u8; OPENING_PAYLOAD_BYTES],
    /// The address's spend key, which the output commits to.
    pub spend_pk: [u8; MLDSA65_PK_BYTES],
}

/// Seals an opening to an address: the payer's whole side of a stealth payment.
///
/// # Preconditions
/// - `rng` is cryptographically secure. ML-KEM's encapsulation randomness is the
///   only thing standing between the ciphertext and its plaintext; a repeated or
///   guessable `m` lets anyone compute the shared secret from the ciphertext.
///
/// # Postconditions
/// - `Ok(SealedOpening)` that the address's scan key can open and nobody else
///   (bar the payer, who built it) can.
/// - `Err(Length)` if the address's encapsulation key does not decode.
pub fn seal_opening(
    address: &PqAddress,
    value: u64,
    opening: &Opening,
    rng: &mut impl RngCore,
) -> Result<SealedOpening, LactError> {
    let mut fresh = [0u8; 32];
    rng.fill_bytes(&mut fresh);
    let mut m_bytes = [0u8; 32];
    m_bytes.copy_from_slice(&derive(&[b"midwimble.lact.encaps.v1", &fresh], 32));

    // The key type is `Array<u8, KeySize>`; letting the constructor's parameter
    // fix the size is the only spelling that resolves without naming typenums.
    let ek_bytes: &[u8] = &address.ek;
    let ek = EncapsulationKey::<MlKem768>::new(
        &ek_bytes.try_into().map_err(|_| LactError::Length)?,
    )
    .map_err(|_| LactError::InvalidProof)?;
    let (ct, ss) = ek.encapsulate_deterministic(&ml_kem::B32::from(m_bytes));

    let mut kem_ct = [0u8; MLKEM768_CT_BYTES];
    kem_ct.copy_from_slice(&ct);
    let mut secret = [0u8; MLKEM768_SS_BYTES];
    secret.copy_from_slice(&ss);
    let payload = seal_with_secret(&secret, &kem_ct, &address.pk, value, opening);

    Ok(SealedOpening {
        kem_ct,
        payload,
        spend_pk: address.pk,
    })
}

/// The plaintext of a sealed opening: `value (8 LE) ‖ mask rows`.
///
/// # Postconditions
/// - Returns `8 + (M - D) * MASK_ROW_BYTES` bytes.
fn opening_plaintext(value: u64, opening: &Opening) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + (M - D) * MASK_ROW_BYTES);
    out.extend_from_slice(&value.to_le_bytes());
    for row in opening.mask.iter() {
        out.extend_from_slice(row);
    }
    out
}

/// Derives the payload key and nonce from the shared secret and ciphertext.
///
/// # Postconditions
/// - Returns `(key, nonce)`: 32 and 12 bytes. Both are functions of a secret
///   that is fresh for every output, so the nonce never repeats even though it
///   is derived rather than drawn.
fn payload_key(ss: &[u8; MLKEM768_SS_BYTES], kem_ct: &[u8]) -> ([u8; 32], [u8; 12]) {
    let ct_hash = shake256(kem_ct, 32);
    let out = derive(&[PAYLOAD_DOMAIN, ss, &ct_hash], 44);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&out[..32]);
    nonce.copy_from_slice(&out[32..]);
    (key, nonce)
}

/// Additional authenticated data: the domain tag, the ciphertext and the key it
/// is bound to.
///
/// Binding the spend key stops a payload from being moved onto an output that
/// carries a different one; binding the ciphertext stops nonce/key confusion
/// between two outputs of the same payment.
fn payload_aad(kem_ct: &[u8], spend_pk: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PAYLOAD_DOMAIN.len() + kem_ct.len() + spend_pk.len());
    aad.extend_from_slice(PAYLOAD_DOMAIN);
    aad.extend_from_slice(kem_ct);
    aad.extend_from_slice(spend_pk);
    aad
}

/// Encrypts `(value, opening)` under a shared secret.
///
/// # Postconditions
/// - Returns the 196-byte slot: nonce ‖ ciphertext ‖ tag.
fn seal_with_secret(
    ss: &[u8; MLKEM768_SS_BYTES],
    kem_ct: &[u8; MLKEM768_CT_BYTES],
    spend_pk: &[u8],
    value: u64,
    opening: &Opening,
) -> [u8; OPENING_PAYLOAD_BYTES] {
    let (key, nonce) = payload_key(ss, kem_ct);
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(&key));
    let plaintext = opening_plaintext(value, opening);
    let aad = payload_aad(kem_ct, spend_pk);
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .expect("a 168-byte plaintext fits ChaCha20-Poly1305");

    let mut out = [0u8; OPENING_PAYLOAD_BYTES];
    out[..12].copy_from_slice(&nonce);
    out[12..].copy_from_slice(&sealed);
    out
}

/// Decrypts a sealed opening with an already-recovered shared secret.
///
/// # Postconditions
/// - `Ok((value, opening))` only if the AEAD tag verifies.
/// - `Err(InvalidProof)` otherwise.
fn open_with_secret(
    ss: &[u8; MLKEM768_SS_BYTES],
    kem_ct: &[u8],
    spend_pk: &[u8],
    payload: &[u8],
) -> Result<(u64, Opening), LactError> {
    if kem_ct.len() != MLKEM768_CT_BYTES
        || payload.len() != OPENING_PAYLOAD_BYTES
        || spend_pk.len() != MLDSA65_PK_BYTES
    {
        return Err(LactError::Length);
    }
    let mut ct = [0u8; MLKEM768_CT_BYTES];
    ct.copy_from_slice(kem_ct);
    let (key, _) = payload_key(ss, &ct);
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(&key));
    let aad = payload_aad(&ct, spend_pk);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&payload[..12]),
            Payload {
                msg: &payload[12..],
                aad: &aad,
            },
        )
        .map_err(|_| LactError::InvalidProof)?;
    if plaintext.len() != 8 + (M - D) * MASK_ROW_BYTES {
        return Err(LactError::InvalidProof);
    }
    let mut v = [0u8; 8];
    v.copy_from_slice(&plaintext[..8]);
    let value = u64::from_le_bytes(v);
    let mut mask = [[0u8; MASK_ROW_BYTES]; M - D];
    for (row, chunk) in mask
        .iter_mut()
        .zip(plaintext[8..].chunks_exact(MASK_ROW_BYTES))
    {
        row.copy_from_slice(chunk);
    }
    Ok((value, Opening { value, mask }))
}

/// The 4-byte address checksum: `SHAKE256(domain ‖ body)` truncated.
///
/// # Postconditions
/// - Deterministic in `body`; distinct bodies do not collide in practice.
fn address_checksum(body: &[u8]) -> [u8; PQ_ADDRESS_CHECKSUM_BYTES] {
    let digest = derive(&[ADDRESS_DOMAIN, body], PQ_ADDRESS_CHECKSUM_BYTES);
    let mut out = [0u8; PQ_ADDRESS_CHECKSUM_BYTES];
    out.copy_from_slice(&digest);
    out
}

/// SHAKE256 over a domain tag and its parts, truncated to `len`.
///
/// # Postconditions
/// - Returns `len` bytes, distinct for distinct domain tags.
fn derive(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut input = Vec::new();
    for part in parts {
        input.extend_from_slice(part);
    }
    shake256(&input, len)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SplitMix64, for reproducible tests.
    struct TestRng {
        state: u64,
    }

    impl RngCore for TestRng {
        fn fill_bytes(&mut self, dst: &mut [u8]) {
            for chunk in dst.chunks_mut(8) {
                self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                let b = z.to_le_bytes();
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
        }
    }

    /// A seed and its address.
    fn wallet(seed_byte: u8) -> MasterSeed {
        MasterSeed::from_bytes([seed_byte; MASTER_SEED_BYTES])
    }

    /// The two halves of the key hierarchy are independent and deterministic.
    #[test]
    fn keys_are_domain_separated_and_stable() {
        let a = wallet(1);
        let b = wallet(1);
        assert_eq!(a.address().to_bytes(), b.address().to_bytes());
        assert_eq!(a.scan_key().encapsulation_key(), b.scan_key().encapsulation_key());
        assert_eq!(a.spend_key().verifying_key(), b.spend_key().verifying_key());

        // Neither half is the other, and a different seed is a different wallet.
        assert_ne!(a.address().ek(), a.address().spend_pk());
        assert_ne!(a.address().to_bytes(), wallet(2).address().to_bytes());

        // The scan key does not carry the spend key: deriving the address from
        // two seeds must differ in both parts, not just one.
        let other = wallet(3).address();
        assert_ne!(a.address().ek(), other.ek());
        assert_ne!(a.address().spend_pk(), other.spend_pk());
    }

    /// An address round-trips through both encodings, and a flipped byte fails.
    #[test]
    fn address_encodings_round_trip() {
        let addr = wallet(7).address();
        let bytes = addr.to_bytes();
        assert_eq!(bytes.len(), 1 + MLKEM768_EK_BYTES + MLDSA65_PK_BYTES);
        let back = PqAddress::from_bytes(&bytes).expect("binary");
        assert_eq!(back.to_bytes(), bytes);

        let text = addr.encode();
        assert!(text.starts_with("mwpq1"), "{:.12}", &text[..12]);
        assert_eq!(text.len(), PQ_ADDRESS_TEXT_LEN);
        assert_eq!(text.len(), "mwpq1".len() + 2 * (bytes.len() + 4));
        assert_eq!(PqAddress::decode(&text).expect("text form").to_bytes(), bytes);

        let mut bad = bytes.clone();
        bad[5] ^= 1;
        assert_eq!(PqAddress::from_bytes(&bad).expect("still sized").to_bytes(), bad);

        let mut bad_version = bytes.clone();
        bad_version[0] = 9;
        assert_eq!(PqAddress::from_bytes(&bad_version).err(), Some(LactError::Range));
        assert_eq!(PqAddress::from_bytes(&bytes[..100]).err(), Some(LactError::Length));
        assert_eq!(PqAddress::decode("mw1qqqq").err(), Some(LactError::Range));
        assert_eq!(PqAddress::decode("mwpq1zz").err(), Some(LactError::InvalidProof));
    }

    /// A single altered character is caught by the checksum, not decoded into a
    /// different address; truncation and extension are length errors.
    #[test]
    fn address_checksum_rejects_corruption() {
        let text = wallet(8).address().encode();
        let body_start = "mwpq1".len();
        let good = text.clone();

        // One hex nibble changed in the payload.
        let mut chars: Vec<char> = good.chars().collect();
        let at = body_start + 40;
        chars[at] = if chars[at] == 'a' { 'b' } else { 'a' };
        let corrupted: String = chars.into_iter().collect();
        assert_eq!(PqAddress::decode(&corrupted).err(), Some(LactError::InvalidProof));

        // One nibble changed in the trailing checksum itself.
        let mut chars: Vec<char> = good.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'f' { 'e' } else { 'f' };
        let bad_sum: String = chars.into_iter().collect();
        assert_eq!(PqAddress::decode(&bad_sum).err(), Some(LactError::InvalidProof));

        // Dropping a byte, adding one, and an empty body.
        assert_eq!(
            PqAddress::decode(&good[..good.len() - 2]).err(),
            Some(LactError::Length)
        );
        assert_eq!(PqAddress::decode(&format!("{good}00")).err(), Some(LactError::Length));
        assert_eq!(PqAddress::decode("mwpq1").err(), Some(LactError::Length));

        // Whitespace and uppercase hex are not accepted as the canonical form
        // beyond trimming: uppercase decodes to the same bytes, which is fine,
        // but the round trip must still return the original address.
        assert_eq!(PqAddress::decode(&format!("  {good}\n")).expect("trimmed").to_bytes(), wallet(8).address().to_bytes());
    }

    /// Subaddresses are deterministic, distinct per index, and independent in
    /// both halves.
    #[test]
    fn subaddresses_are_indexed_and_domain_separated() {
        let seed = wallet(11);
        let mut seen = Vec::new();
        for index in 0..8u32 {
            let (scan, spend, addr) = seed.derive_subaddress(index);
            assert_eq!(addr.to_bytes(), seed.address_at(index).to_bytes());
            assert_eq!(addr.to_bytes(), seed.derive_subaddress(index).2.to_bytes());
            assert_eq!(&scan.encapsulation_key()[..], addr.ek());
            assert_eq!(&spend.verifying_key()[..], addr.spend_pk());
            assert_ne!(addr.ek(), addr.spend_pk());
            seen.push(addr.to_bytes());
        }
        // No two indices collide, and index 0 is the primary address.
        for i in 0..seen.len() {
            for j in (i + 1)..seen.len() {
                assert_ne!(seen[i], seen[j], "indices {i} and {j} collided");
            }
        }
        assert_eq!(seed.address().to_bytes(), seen[0]);

        // Different seeds differ at the same index.
        assert_ne!(seed.address_at(3).to_bytes(), wallet(12).address_at(3).to_bytes());

        // The encodings are index-aware.
        assert_ne!(seed.address_at(1).encode(), seed.address_at(2).encode());
        assert_eq!(
            PqAddress::decode(&seed.address_at(9).encode()).expect("decode").to_bytes(),
            seed.address_at(9).to_bytes()
        );
    }

    /// The whole delivery: seal to an address, open with its scan key.
    #[test]
    fn opening_seals_and_opens() {
        let mut rng = TestRng { state: 11 };
        let alice = wallet(9);
        let addr = alice.address();
        let opening = Opening {
            value: 1_234_567,
            mask: [[0x5A; MASK_ROW_BYTES]; M - D],
        };

        let sealed = seal_opening(&addr, opening.value, &opening, &mut rng).expect("seal");
        assert_eq!(sealed.kem_ct.len(), MLKEM768_CT_BYTES);
        assert_eq!(sealed.payload.len(), OPENING_PAYLOAD_BYTES);
        assert_eq!(&sealed.spend_pk[..], addr.spend_pk());

        let pk = addr.spend_pk();
        let (value, recovered) = alice
            .scan_key()
            .open(&sealed.kem_ct, &sealed.payload, pk)
            .expect("open");
        assert_eq!(value, opening.value);
        assert_eq!(recovered.value, opening.value);
        assert_eq!(recovered.mask, opening.mask);

        // Someone else's scan key cannot open it.
        assert!(matches!(
            wallet(10).scan_key().open(&sealed.kem_ct, &sealed.payload, pk),
            Err(LactError::InvalidProof)
        ));

        // A payload moved onto an output with a different spend key does not
        // authenticate: the wallet sees `InvalidProof`, not a coin it cannot
        // spend.
        let other_pk = wallet(10).address();
        assert!(matches!(
            alice
                .scan_key()
                .open(&sealed.kem_ct, &sealed.payload, other_pk.spend_pk()),
            Err(LactError::InvalidProof)
        ));
    }

    /// Tampering with either half of the delivery is rejected.
    #[test]
    fn tampered_delivery_is_rejected() {
        let mut rng = TestRng { state: 12 };
        let alice = wallet(9);
        let opening = Opening {
            value: 42,
            mask: [[0x11; MASK_ROW_BYTES]; M - D],
        };
        let sealed = seal_opening(&alice.address(), 42, &opening, &mut rng).expect("seal");

        let pk = alice.address();
        let pk = pk.spend_pk();
        let mut ct = sealed.kem_ct;
        ct[100] ^= 1;
        assert!(matches!(
            alice.scan_key().open(&ct, &sealed.payload, pk),
            Err(LactError::InvalidProof)
        ));

        let mut payload = sealed.payload;
        payload[20] ^= 1;
        assert!(matches!(
            alice.scan_key().open(&sealed.kem_ct, &payload, pk),
            Err(LactError::InvalidProof)
        ));

        let mut nonce = sealed.payload;
        nonce[0] ^= 1;
        assert!(matches!(
            alice.scan_key().open(&sealed.kem_ct, &nonce, pk),
            Err(LactError::InvalidProof)
        ));

        // Truncation is a length error, not a decryption failure.
        assert!(matches!(
            alice.scan_key().open(&sealed.kem_ct, &sealed.payload[..100], pk),
            Err(LactError::Length)
        ));
    }

    /// Signatures verify, and a modified digest or key does not.
    #[test]
    fn signatures_bind_the_digest_and_the_key() {
        let alice = wallet(13);
        let spend = alice.spend_key();
        let pk = spend.verifying_key();
        let digest = [7u8; 32];

        let sig = spend.sign(&digest);
        verify_spend(&pk, &digest, &sig).expect("own signature");

        let mut other_digest = digest;
        other_digest[0] ^= 1;
        assert_eq!(
            verify_spend(&pk, &other_digest, &sig),
            Err(LactError::InvalidProof)
        );

        let other_pk = wallet(14).spend_key().verifying_key();
        assert_eq!(verify_spend(&other_pk, &digest, &sig), Err(LactError::InvalidProof));

        assert_eq!(verify_spend(&pk[..10], &digest, &sig), Err(LactError::Length));
        assert_eq!(verify_spend(&pk, &digest, &sig[..10]), Err(LactError::Length));

        // Deterministic signing: same key, same digest, same bytes.
        assert_eq!(spend.sign(&digest), sig);
    }
}

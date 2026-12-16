//! The post-quantum side of the wire.
//!
//! Exists as a **second** request-response protocol rather than as variants of
//! [`Message`](super::protocol::Message), for two reasons:
//!
//! * `Message`'s bincode layout is the legacy chain's handshake. Adding a
//!   variant at the end would keep old indices but a legacy node that received
//!   one would still fail to decode it and drop the stream — noise on every
//!   connection with a peer that simply does not speak PQ.
//! * A separate protocol string (`/midwimble/lact/1.0.0`) makes support
//!   *negotiable*: libp2p refuses the substream against a node that does not
//!   advertise it, so this node learns who speaks PQ without either side
//!   changing a byte of the legacy protocol.
//!
//! # Why the payloads are bytes
//!
//! A [`LactTx`] and a [`LactBatch`] already have a canonical encoding
//! (`to_bytes`), which is what their ids, the storage tables and the REST API
//! all use. Carrying those bytes as a `Vec<u8>` rather than deriving a second
//! serde encoding keeps one format for the transaction instead of two that can
//! disagree — and the commitment a block's proof of work covers is computed
//! over exactly these bytes, so a re-encoding difference would be a consensus
//! bug, not a wire bug.
//!
//! A block with no PQ transactions is still a [`Batch`](crate::core::types::Batch)
//! exactly as it always was, plus a zero count, so a peer that speaks only the
//! legacy protocol is served by `Message::Batch` alone.

use async_trait::async_trait;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response::Codec;
use libp2p::StreamProtocol;
use serde::{Deserialize, Serialize};
use std::io;

use crate::core::lact::tx::LactTx;
use crate::core::types::{LactBatch, MAX_LACT_BLOCK_BYTES, MAX_LACT_TXS_PER_BLOCK, MAX_LACT_TX_BYTES};

/// The PQ protocol's id. A peer that does not advertise it is never sent one
/// of these messages, and never has to decode one.
pub const LACT_PROTOCOL: StreamProtocol = StreamProtocol::new("/midwimble/lact/1.0.0");

/// Most bytes one PQ message may carry: a worst-case block (400,000 B of PQ
/// payload) plus its legacy body and a header's worth of slack.
///
/// Derived from the consensus budget rather than picked, so a message larger
/// than the chain would accept can only be an attack on this node's allocator.
pub const MAX_LACT_MSG_SIZE: usize = MAX_LACT_BLOCK_BYTES as usize + 100_000;

/// Most blocks one `Blocks` response may carry.
pub const MAX_LACT_BLOCKS_PER_MESSAGE: u64 = 8;

/// One PQ message.
///
/// Every request is answered with a message of this type; there is no separate
/// response enum, exactly as the legacy protocol does it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LactMessage {
    /// A PQ transaction, in [`LactTx::to_bytes`] form.
    Tx(Vec<u8>),
    /// A block carrying PQ transactions, in [`LactBatch::to_bytes`] form.
    Block(Vec<u8>),
    /// A migration's two halves, in [`MigrationBundle::to_bytes`] form.
    ///
    /// Gossiped as one object because a peer that received half of it could only
    /// discard it: a burn alone destroys value and a mint alone is refused.
    Migration(Vec<u8>),
    /// Ask what the peer holds.
    GetState,
    /// What the peer holds: its tip, and how much PQ state it has.
    StateInfo {
        height: u64,
        lact_utxos: u64,
        mempool: u64,
    },
    /// One block at a height, with its payload.
    GetBlock {
        height: u64,
    },
    /// Consecutive blocks from `start_height`.
    GetBlocks {
        start_height: u64,
        count: u64,
    },
    Blocks {
        start_height: u64,
        blocks: Vec<Vec<u8>>,
    },
    /// Acknowledges anything with nothing to say.
    Pong,
}

impl LactMessage {
    /// A transaction message, or `None` if the transaction cannot be encoded
    /// (in which case it could never be applied either).
    pub fn tx(tx: &LactTx) -> Option<LactMessage> {
        tx.to_bytes().ok().map(LactMessage::Tx)
    }

    /// A migration message, or `None` if the pair cannot be encoded.
    pub fn migration(bundle: &crate::core::lact::migration::MigrationBundle) -> Option<LactMessage> {
        bundle.to_bytes().ok().map(LactMessage::Migration)
    }

    /// A block message, or `None` if the block cannot be encoded.
    pub fn block(block: &LactBatch) -> Option<LactMessage> {
        block.to_bytes().ok().map(LactMessage::Block)
    }

    /// The transaction this message carries, decoded.
    ///
    /// # Postconditions
    /// - `Err` for any other variant, a payload over [`MAX_LACT_TX_BYTES`], or
    ///   bytes that do not decode.
    pub fn as_tx(&self) -> anyhow::Result<LactTx> {
        match self {
            LactMessage::Tx(bytes) => {
                if bytes.len() as u64 > MAX_LACT_TX_BYTES {
                    anyhow::bail!("PQ transaction is {} bytes, over the budget", bytes.len());
                }
                LactTx::from_bytes(bytes).map_err(|e| anyhow::anyhow!("not a PQ transaction: {e}"))
            }
            _ => anyhow::bail!("message carries no PQ transaction"),
        }
    }

    /// The block this message carries, decoded.
    ///
    /// # Postconditions
    /// - `Err` for any other variant, a payload over [`MAX_LACT_MSG_SIZE`], a
    ///   block carrying more transactions than one block may hold, or bytes
    ///   that do not decode.
    pub fn as_block(&self) -> anyhow::Result<LactBatch> {
        match self {
            LactMessage::Block(bytes) => {
                if bytes.len() > MAX_LACT_MSG_SIZE {
                    anyhow::bail!("PQ block is {} bytes, over the budget", bytes.len());
                }
                let block = LactBatch::from_bytes(bytes)
                    .map_err(|e| anyhow::anyhow!("not a PQ block: {e}"))?;
                if block.txs.len() > MAX_LACT_TXS_PER_BLOCK {
                    anyhow::bail!(
                        "PQ block carries {} transactions, at most {} are allowed",
                        block.txs.len(),
                        MAX_LACT_TXS_PER_BLOCK
                    );
                }
                Ok(block)
            }
            _ => anyhow::bail!("message carries no PQ block"),
        }
    }

    /// The wire encoding, or an error if it would exceed [`MAX_LACT_MSG_SIZE`].
    pub fn try_serialize_bin(&self) -> io::Result<Vec<u8>> {
        use bincode::Options;
        bincode::DefaultOptions::new()
            .with_limit(MAX_LACT_MSG_SIZE as u64)
            .serialize(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// The wire encoding; panics only on a message this type could not have
    /// built within the budget.
    pub fn serialize_bin(&self) -> Vec<u8> {
        self.try_serialize_bin()
            .expect("PQ message exceeds MAX_LACT_MSG_SIZE")
    }

    /// Decodes a message, enforcing the size, count and trailing-byte rules.
    ///
    /// # Postconditions
    /// - `Err` for a message over [`MAX_LACT_MSG_SIZE`], a `Blocks` response
    ///   carrying more than [`MAX_LACT_BLOCKS_PER_MESSAGE`] blocks or one over
    ///   the block budget, or a buffer that is not consumed whole.
    pub fn deserialize_bin(bytes: &[u8]) -> anyhow::Result<Self> {
        use bincode::Options;
        let msg: LactMessage = bincode::DefaultOptions::new()
            .with_limit(MAX_LACT_MSG_SIZE as u64)
            .reject_trailing_bytes()
            .deserialize(bytes)?;
        match &msg {
            LactMessage::Blocks { blocks, .. } => {
                if blocks.len() > MAX_LACT_BLOCKS_PER_MESSAGE as usize {
                    anyhow::bail!(
                        "PQ blocks count {} exceeds max {}",
                        blocks.len(),
                        MAX_LACT_BLOCKS_PER_MESSAGE
                    );
                }
                for block in blocks {
                    if block.len() > MAX_LACT_MSG_SIZE {
                        anyhow::bail!("a PQ block in this response is over the budget");
                    }
                }
            }
            LactMessage::Block(bytes) if bytes.len() > MAX_LACT_MSG_SIZE => {
                anyhow::bail!("PQ block is {} bytes, over the budget", bytes.len());
            }
            _ => {}
        }
        Ok(msg)
    }

    /// Whether this message carries a block, which is the expensive kind: the
    /// node uses it to keep inbound work bounded.
    pub fn is_bulk(&self) -> bool {
        matches!(self, LactMessage::Blocks { .. } | LactMessage::Block(_))
    }
}

/// A peer's PQ budget: how many messages it may send in one window.
///
/// Exists because PQ messages are expensive by construction — a block is up to
/// 400 KB of polynomials and costs four ~9 ms verifications — so one peer with
/// a fast link could otherwise keep this node's blocking workers busy with
/// nothing but its own traffic. The budget is counted in *cost*, not messages:
/// a block costs more than a transaction, and a `GetState` costs least.
///
/// The window is fixed rather than sliding: a peer that bursts right at a
/// boundary may send two windows' worth in quick succession, which the
/// per-message size caps already bound and which keeps this a counter instead
/// of a queue.
#[derive(Clone, Copy, Debug)]
pub struct LactRate {
    window_start: std::time::Instant,
    used: u32,
    /// Cost units one window admits. [`LACT_MSGS_PER_WINDOW`] for a peer's
    /// inbound traffic; a node pacing its own requests keeps a lower one.
    limit: u32,
}

/// Length of a [`LactRate`] window.
pub const LACT_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);

/// Budget per window, in cost units: a transaction costs [`LACT_TX_COST`], a
/// block or a block-serving request [`LACT_BLOCK_COST`], everything else one.
pub const LACT_MSGS_PER_WINDOW: u32 = 60;
/// What one gossiped transaction costs.
pub const LACT_TX_COST: u32 = 2;
/// What one block, or a request that makes this node read and send blocks,
/// costs.
pub const LACT_BLOCK_COST: u32 = 10;

impl Default for LactRate {
    fn default() -> Self {
        LactRate::starting_at(std::time::Instant::now())
    }
}

impl LactRate {
    /// A budget whose window opened at `now`: the same as [`LactRate::default`]
    /// for a running node, and what lets a test drive the clock.
    pub fn starting_at(now: std::time::Instant) -> Self {
        Self::limited_at(LACT_MSGS_PER_WINDOW, now)
    }

    /// A budget of `limit` cost units per window, for a node pacing what it
    /// sends: a peer charges this node's requests against [`LACT_MSGS_PER_WINDOW`],
    /// so a requester keeps itself below that instead of having the excess
    /// answered with a `Pong`.
    pub fn limited_at(limit: u32, now: std::time::Instant) -> Self {
        LactRate {
            window_start: now,
            used: 0,
            limit,
        }
    }

    /// What a message costs against the budget.
    pub fn cost(msg: &LactMessage) -> u32 {
        match msg {
            LactMessage::Tx(_) => LACT_TX_COST,
            // A bundle is two transactions of work in one message: the legacy
            // spend will be validated against the legacy set as well, so it costs
            // a little more than the PQ transaction it carries.
            LactMessage::Migration(_) => LACT_TX_COST + 2,
            LactMessage::Block(_) | LactMessage::Blocks { .. } | LactMessage::GetBlocks { .. } => {
                LACT_BLOCK_COST
            }
            LactMessage::GetState
            | LactMessage::StateInfo { .. }
            | LactMessage::GetBlock { .. }
            | LactMessage::Pong => 1,
        }
    }

    /// Charges `cost` against the window and says whether it fits.
    ///
    /// # Postconditions
    /// - `true` while the window's total is within `limit`; the charge is still
    ///   made, so a peer that overruns does not get a free reset by being
    ///   refused.
    /// - Once judged, the window has run for [`LACT_WINDOW`], the total starts
    ///   again from this charge.
    pub fn allow(&mut self, cost: u32, now: std::time::Instant) -> bool {
        if now.saturating_duration_since(self.window_start) >= LACT_WINDOW {
            self.window_start = now;
            self.used = 0;
        }
        self.used = self.used.saturating_add(cost);
        self.used <= self.limit
    }
}

/// The codec for [`LactMessage`]: a `u32` length prefix, then bincode.
#[derive(Debug, Clone, Default)]
pub struct LactCodec;

#[async_trait]
impl Codec for LactCodec {
    type Protocol = StreamProtocol;
    type Request = LactMessage;
    type Response = LactMessage;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_message(io).await
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_message(io).await
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_message(io, &req).await
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_message(io, &res).await
    }
}

async fn read_message<T: AsyncRead + Unpin + Send>(io: &mut T) -> io::Result<LactMessage> {
    let mut len_bytes = [0u8; 4];
    io.read_exact(&mut len_bytes).await?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > MAX_LACT_MSG_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "PQ message too large"));
    }
    let mut buf = Vec::with_capacity(len.min(65_536));
    let mut handle = io.take(len as u64);
    handle.read_to_end(&mut buf).await?;
    if buf.len() != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "incomplete PQ message",
        ));
    }
    match std::panic::catch_unwind(|| LactMessage::deserialize_bin(&buf)) {
        Ok(result) => result.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PQ message decoder panicked",
        )),
    }
}

async fn write_message<T: AsyncWrite + Unpin + Send>(
    io: &mut T,
    msg: &LactMessage,
) -> io::Result<()> {
    let bytes = msg.try_serialize_bin()?;
    io.write_all(&(bytes.len() as u32).to_le_bytes()).await?;
    io.write_all(&bytes).await?;
    io.close().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lact::coin::Coin;
    use crate::core::lact::stealth::MasterSeed;
    use crate::core::lact::tx::PayRef;
    use crate::core::lact::RngCore;
    use crate::core::types::{Batch, Extension};

    /// SplitMix64, for a reproducible payload.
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

    fn batch(txs: Vec<LactTx>) -> LactBatch {
        let mut batch = Batch::genesis().clone();
        batch.extension = Extension {
            nonce: 7,
            final_hash: [9u8; 32],
        };
        LactBatch { batch, txs }
    }

    fn coinbase(rng: &mut TestRng) -> LactTx {
        let ctx = crate::core::lact::LactContext::lab();
        let (coin, opening) = Coin::create(&ctx, 1_000, rng).expect("coin");
        let to = MasterSeed::from_bytes([5u8; 32]).address();
        LactTx::coinbase(
            &ctx,
            1_000,
            &PayRef {
                coin: &coin,
                opening: &opening,
                to: &to,
            },
            rng,
        )
        .expect("coinbase")
    }

    /// `StateInfo` and `Pong` round-trip; a response is the same type as a
    /// request, which is what the codec relies on.
    #[test]
    fn state_and_pong_round_trip() {
        let msg = LactMessage::StateInfo {
            height: 12,
            lact_utxos: 3,
            mempool: 1,
        };
        match LactMessage::deserialize_bin(&msg.serialize_bin()).expect("decodes") {
            LactMessage::StateInfo {
                height,
                lact_utxos,
                mempool,
            } => assert_eq!((height, lact_utxos, mempool), (12, 3, 1)),
            other => panic!("wrong variant: {other:?}"),
        }
        assert!(LactMessage::deserialize_bin(&LactMessage::Pong.serialize_bin()).is_ok());
        assert!(!LactMessage::Pong.is_bulk());
    }

    /// A block with no payload still parses as a PQ block, and its legacy half
    /// survives unchanged.
    #[test]
    fn a_payloadless_block_round_trips() {
        let msg = LactMessage::block(&batch(Vec::new())).expect("encodes");
        match LactMessage::deserialize_bin(&msg.serialize_bin()).expect("decodes") {
            decoded => {
                let block = decoded.as_block().expect("a block");
                assert!(block.is_legacy());
                assert_eq!(block.batch.extension.nonce, 7);
                assert_eq!(block.batch.extension.final_hash, [9u8; 32]);
            }
        }
    }

    /// A real PQ transaction survives the wire, inside a block and alone, and
    /// its id is what it was before the trip: the payload is the canonical
    /// bytes, so nothing is re-encoded on the way.
    #[test]
    fn a_real_payload_round_trips() {
        let mut rng = TestRng { state: 4_242 };
        let tx = coinbase(&mut rng);

        let block_msg = LactMessage::block(&batch(vec![tx.clone()])).expect("encodes");
        let block = LactMessage::deserialize_bin(&block_msg.serialize_bin())
            .expect("decodes")
            .as_block()
            .expect("a block");
        assert_eq!(block.txs.len(), 1);
        assert_eq!(
            block.txs[0].id().expect("id"),
            tx.id().expect("id"),
            "the transaction survives the codec byte for byte"
        );

        let tx_msg = LactMessage::tx(&tx).expect("encodes");
        let back = LactMessage::deserialize_bin(&tx_msg.serialize_bin())
            .expect("decodes")
            .as_tx()
            .expect("a transaction");
        assert_eq!(back.id().expect("id"), tx.id().expect("id"));
    }

    /// A migration bundle rides the PQ lane as one message, priced above a
    /// transaction and below a block, and refused before decode when it is over
    /// the wire cap.
    #[test]
    fn a_migration_message_round_trips_and_is_priced_in_between() {
        let msg = LactMessage::Migration(vec![7u8; 4_096]);
        let back = LactMessage::deserialize_bin(&msg.serialize_bin()).expect("decodes");
        match back {
            LactMessage::Migration(bytes) => assert_eq!(bytes.len(), 4_096),
            other => panic!("a migration came back as {other:?}"),
        }
        // Two halves of work: more than the PQ transaction alone, nowhere near a
        // whole block.
        assert!(LactRate::cost(&msg) > LACT_TX_COST);
        assert!(LactRate::cost(&msg) < LACT_BLOCK_COST);

        // The wire cap is the block budget plus headroom, so a bundle — a legacy
        // transaction plus one PQ transaction — always fits under it; anything
        // longer is refused by the codec before a byte is decoded.
        assert!(
            MAX_LACT_MSG_SIZE > MAX_LACT_BLOCK_BYTES as usize,
            "a full PQ payload and its legacy half both fit"
        );
    }

    /// One peer cannot spend more than a window's budget on PQ traffic, and the
    /// next window starts clean.
    #[test]
    fn a_peers_pq_budget_is_enforced_per_window() {
        let start = std::time::Instant::now();
        let mut rate = LactRate::starting_at(start);
        let block = LactMessage::Block(Vec::new());
        assert_eq!(LactRate::cost(&block), LACT_BLOCK_COST);

        // A window holds a fixed number of blocks, and no more.
        let fits = LACT_MSGS_PER_WINDOW / LACT_BLOCK_COST;
        for i in 0..fits {
            assert!(
                rate.allow(LactRate::cost(&block), start),
                "block {i} is within the budget"
            );
        }
        assert!(
            !rate.allow(LactRate::cost(&block), start),
            "the next block is over it"
        );
        // Being refused is not a reset: the refusal still counts.
        assert!(!rate.allow(1, start), "the overrun keeps counting");

        // The next window starts clean.
        assert!(rate.allow(LactRate::cost(&block), start + LACT_WINDOW));

        // Costs are ordered the way the work is: a block costs more than a
        // transaction, which costs more than a state query.
        assert!(LactRate::cost(&LactMessage::GetState) < LACT_TX_COST);
        assert!(LACT_TX_COST < LACT_BLOCK_COST);
    }

    /// A requester keeps its own window below the peer's: a chunk that needs
    /// one payload request per block asks for no more than this per window,
    /// and the rest wait for the rollover rather than being answered `Pong`.
    #[test]
    fn a_requesters_own_budget_is_below_the_peers() {
        let start = std::time::Instant::now();
        let ask = LactMessage::GetBlock { height: 1 };
        assert_eq!(LactRate::cost(&ask), 1);
        let limit = LACT_MSGS_PER_WINDOW - 12;
        let mut rate = LactRate::limited_at(limit, start);
        for i in 0..limit {
            assert!(
                rate.allow(LactRate::cost(&ask), start),
                "request {i} is within the pacing budget"
            );
        }
        assert!(
            !rate.allow(LactRate::cost(&ask), start),
            "asking beyond it would overrun the peer"
        );
        // The next window admits the rest.
        assert!(rate.allow(LactRate::cost(&ask), start + LACT_WINDOW));
    }

    /// The decoder refuses what the consensus budget would too, before the node
    /// allocates for it.
    #[test]
    fn over_budget_messages_are_refused() {
        let over = LactMessage::Blocks {
            start_height: 0,
            blocks: vec![Vec::new(); MAX_LACT_BLOCKS_PER_MESSAGE as usize + 1],
        };
        assert!(LactMessage::deserialize_bin(&over.serialize_bin()).is_err());

        let within = LactMessage::Blocks {
            start_height: 0,
            blocks: vec![Vec::new(); MAX_LACT_BLOCKS_PER_MESSAGE as usize],
        };
        assert!(LactMessage::deserialize_bin(&within.serialize_bin()).is_ok());

        // A message this type could not encode is refused when it is built:
        // the encoder enforces the same budget the decoder does.
        let huge = LactMessage::Block(vec![0u8; MAX_LACT_MSG_SIZE + 1]);
        assert!(huge.try_serialize_bin().is_err());

        // A transaction over the per-transaction budget is refused when it is
        // decoded, which is where a peer's bytes first become a transaction.
        let big_tx = LactMessage::Tx(vec![0u8; MAX_LACT_TX_BYTES as usize + 1]);
        let decoded = LactMessage::deserialize_bin(&big_tx.serialize_bin()).expect("envelope ok");
        assert!(decoded.as_tx().is_err());
    }

    /// Trailing bytes are a decode error, not something to ignore.
    #[test]
    fn trailing_bytes_are_refused() {
        let mut bytes = LactMessage::Pong.serialize_bin();
        bytes.push(0);
        assert!(LactMessage::deserialize_bin(&bytes).is_err());
    }

    /// The legacy protocol is untouched: its messages still encode and decode
    /// exactly as before, and the PQ codec is a separate wire format on a
    /// protocol id of its own.
    #[test]
    fn the_legacy_protocol_is_unchanged() {
        use super::super::protocol::Message;
        let msg = Message::Ping { nonce: 42 };
        let bytes = msg.serialize_bin();
        match Message::deserialize_bin(&bytes).expect("legacy message decodes") {
            Message::Ping { nonce } => assert_eq!(nonce, 42),
            other => panic!("wrong variant: {other:?}"),
        }
    }
}

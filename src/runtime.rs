//! Self-contained runtime built directly on `cloudapp3/tgbot-rs` (`crates/core`):
//! - 16 MiB-stack persistent JSON decoder preventing debug-build stack overflows on
//!   large inline Bot API structs (`Update`, `ChatFullInfo`, `Message`);
//! - Tag-discriminated `RawChatMember` & `MyChatMemberMeta` decoding compatible across
//!   both unpushed and live `tgbot-rs` revisions;
//! - [`RetryTransport`] with token redaction and selective idempotent retries (429/5xx/network);
//! - Bounded [`Dispatcher`] (`mpsc` queue + `Semaphore` workers + timeout + panic isolation);
//! - [`run_polling`] long-polling loop and [`WebhookIngestor`] (`AckAfterEnqueue` backpressure).

use std::borrow::Borrow;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, mpsc as std_mpsc};
use std::time::Duration;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tgbot_rs::methods::GetUpdatesParams;
use tgbot_rs::transport::{BoxFuture, Call, Transport};
use tgbot_rs::types::{Chat, MaybeInaccessibleMessage, Message, Update, User};
use tgbot_rs::{Bot, Error};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::warn;

/// Canonical HTTP header carrying Telegram's `setWebhook.secret_token`.
pub const WEBHOOK_SECRET_HEADER: &str = "x-telegram-bot-api-secret-token";

/// Maximum webhook JSON body accepted (`2 MiB`).
pub const DEFAULT_MAX_WEBHOOK_BODY_BYTES: usize = 2 * 1024 * 1024;

const DECODER_STACK_BYTES: usize = 16 * 1024 * 1024;

type BoxedDecodeJob = Box<dyn FnOnce() + Send + 'static>;

fn decoder_tx() -> &'static std_mpsc::Sender<BoxedDecodeJob> {
    static TX: OnceLock<std_mpsc::Sender<BoxedDecodeJob>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = std_mpsc::channel::<BoxedDecodeJob>();
        std::thread::Builder::new()
            .name("vmbot-rs-decoder".into())
            .stack_size(DECODER_STACK_BYTES)
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job();
                }
            })
            .expect("spawn 16 MiB vmbot-rs decoder thread");
        tx
    })
}

/// Tag-explicit `ChatMember` representation used for `getChatMember` and
/// `getChatAdministrators`, guaranteeing zero untagged-enum shadowing across all
/// `tgbot-rs` snapshots.
#[derive(Debug, Clone, Deserialize)]
pub struct RawChatMember {
    pub status: String,
    pub user: User,
    #[serde(default)]
    pub can_delete_messages: bool,
    #[serde(default)]
    pub can_restrict_members: bool,
}

impl RawChatMember {
    pub fn is_admin_or_owner(&self) -> bool {
        matches!(self.status.as_str(), "creator" | "administrator")
    }

    pub fn can_restrict_or_owner(&self) -> bool {
        self.status == "creator" || (self.status == "administrator" && self.can_restrict_members)
    }
}

/// Tag-explicit `my_chat_member` transition snapshot extracted directly from wire JSON.
#[derive(Debug, Clone)]
pub struct MyChatMemberMeta {
    pub chat: Chat,
    pub old_status: String,
    pub new_status: String,
    pub can_delete_messages: bool,
}

/// Tag-explicit `chat_member` transition snapshot for silent join-time anti-billboard inspection.
#[derive(Debug, Clone)]
pub struct ChatMemberJoinMeta {
    pub chat: Chat,
    pub actor_id: i64,
    pub old_status: String,
    pub old_is_member: Option<bool>,
    pub new_status: String,
    pub new_is_member: Option<bool>,
    pub member_user: User,
}

impl ChatMemberJoinMeta {
    pub fn is_fresh_join(&self) -> bool {
        let was_outside = matches!(self.old_status.as_str(), "left" | "kicked")
            || (self.old_status == "restricted" && self.old_is_member == Some(false));
        let now_inside = matches!(
            self.new_status.as_str(),
            "member" | "administrator" | "creator"
        ) || (self.new_status == "restricted"
            && self.new_is_member != Some(false));
        was_outside && now_inside
    }
}

#[derive(Deserialize)]
struct RawChatMemberUpdated {
    chat: Chat,
    old_chat_member: RawMemberStatusOnly,
    new_chat_member: RawNewMemberPerms,
}

#[derive(Deserialize)]
struct RawUserChatMemberUpdated {
    chat: Chat,
    from: User,
    old_chat_member: RawJoinMemberState,
    new_chat_member: RawJoinMemberTarget,
}

#[derive(Deserialize)]
struct RawJoinMemberState {
    status: String,
    #[serde(default)]
    is_member: Option<bool>,
}

#[derive(Deserialize)]
struct RawJoinMemberTarget {
    status: String,
    user: User,
    #[serde(default)]
    is_member: Option<bool>,
}

#[derive(Deserialize)]
struct RawMemberStatusOnly {
    status: String,
}

#[derive(Deserialize)]
struct RawNewMemberPerms {
    status: String,
    #[serde(default)]
    can_delete_messages: bool,
}

/// Discriminant of incoming updates handled by `vmbot-rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateKind {
    Message,
    EditedMessage,
    CallbackQuery,
    MyChatMember,
    ChatMember,
    Other,
}

impl UpdateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::EditedMessage => "edited_message",
            Self::CallbackQuery => "callback_query",
            Self::MyChatMember => "my_chat_member",
            Self::ChatMember => "chat_member",
            Self::Other => "other",
        }
    }
}

/// Parsed slash command (`/cmd` or `/cmd@bot args`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedCommand<'a> {
    pub name: &'a str,
    pub bot_username: Option<&'a str>,
    pub args: &'a str,
}

/// Heap-boxed incoming [`Update`] paired with tag-accurate `my_chat_member` metadata.
#[derive(Clone)]
pub struct IncomingUpdate {
    pub update: Arc<Update>,
    pub kind: UpdateKind,
    pub my_chat_member_meta: Option<MyChatMemberMeta>,
    pub chat_member_meta: Option<ChatMemberJoinMeta>,
}

impl IncomingUpdate {
    pub fn update_id(&self) -> i64 {
        self.update.update_id
    }

    pub fn effective_message(&self) -> Option<&Message> {
        let u = &*self.update;
        if let Some(ref m) = u.message {
            return Some(Borrow::borrow(m));
        }
        if let Some(ref m) = u.edited_message {
            return Some(Borrow::borrow(m));
        }
        if let Some(ref cb) = u.callback_query
            && let Some(MaybeInaccessibleMessage::Message(ref msg)) = cb.message
        {
            return Some(Borrow::borrow(msg));
        }
        None
    }

    pub fn command(&self) -> Option<ParsedCommand<'_>> {
        if self.update.callback_query.is_some() {
            return None;
        }
        let msg = self.effective_message()?;
        let raw = msg.text.as_deref().or(msg.caption.as_deref())?.trim_start();
        parse_command_str(raw)
    }
}

pub fn parse_command_str(text: &str) -> Option<ParsedCommand<'_>> {
    let rest = text.strip_prefix('/')?;
    let token_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let token = &rest[..token_end];
    if token.is_empty() {
        return None;
    }
    let (name, bot_username) = match token.split_once('@') {
        Some((cmd, bot)) => {
            if cmd.is_empty() || bot.is_empty() {
                return None;
            }
            (cmd, Some(bot))
        }
        None => (token, None),
    };
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return None;
    }
    let args = rest[token_end..].trim();
    Some(ParsedCommand {
        name,
        bot_username,
        args,
    })
}

fn build_incoming_from_value(mut val: serde_json::Value) -> Result<IncomingUpdate, String> {
    let my_chat_member_meta = val
        .get("my_chat_member")
        .cloned()
        .and_then(|v| serde_json::from_value::<RawChatMemberUpdated>(v).ok())
        .map(|parsed| MyChatMemberMeta {
            chat: parsed.chat,
            old_status: parsed.old_chat_member.status,
            new_status: parsed.new_chat_member.status,
            can_delete_messages: parsed.new_chat_member.can_delete_messages,
        });

    // Strip `my_chat_member` before untagged `ChatMember` deserialization on older SDK snapshots
    // if we already captured `my_chat_member_meta`, avoiding untagged variant shadowing!
    let chat_member_meta = val
        .get("chat_member")
        .cloned()
        .and_then(|v| serde_json::from_value::<RawUserChatMemberUpdated>(v).ok())
        .map(|parsed| ChatMemberJoinMeta {
            chat: parsed.chat,
            actor_id: parsed.from.id,
            old_status: parsed.old_chat_member.status,
            old_is_member: parsed.old_chat_member.is_member,
            new_status: parsed.new_chat_member.status,
            new_is_member: parsed.new_chat_member.is_member,
            member_user: parsed.new_chat_member.user,
        });

    if let Some(obj) = val.as_object_mut() {
        if my_chat_member_meta.is_some() {
            obj.remove("my_chat_member");
        }
        if chat_member_meta.is_some() {
            obj.remove("chat_member");
        }
    }

    let update: Update = serde_json::from_value(val).map_err(|e| e.to_string())?;
    let kind = if my_chat_member_meta.is_some() || update.my_chat_member.is_some() {
        UpdateKind::MyChatMember
    } else if chat_member_meta.is_some() || update.chat_member.is_some() {
        UpdateKind::ChatMember
    } else if update.message.is_some() {
        UpdateKind::Message
    } else if update.edited_message.is_some() {
        UpdateKind::EditedMessage
    } else if update.callback_query.is_some() {
        UpdateKind::CallbackQuery
    } else {
        UpdateKind::Other
    };

    Ok(IncomingUpdate {
        update: Arc::new(update),
        kind,
        my_chat_member_meta,
        chat_member_meta,
    })
}

/// Stack-safely decode a single [`IncomingUpdate`] from UTF-8 JSON bytes.
pub async fn decode_update_bytes(bytes: Vec<u8>) -> Result<IncomingUpdate, String> {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let job: BoxedDecodeJob = Box::new(move || {
        let res = serde_json::from_slice::<serde_json::Value>(&bytes)
            .map_err(|e| e.to_string())
            .and_then(build_incoming_from_value);
        let _ = reply_tx.send(res);
    });
    decoder_tx()
        .send(job)
        .map_err(|_| "vmbot-rs decoder thread terminated".to_owned())?;
    reply_rx
        .await
        .map_err(|_| "vmbot-rs decoder thread dropped reply".to_owned())?
}

/// Stack-safely decode a [`serde_json::Value`] into [`IncomingUpdate`] (convenience for tests).
pub async fn decode_update_value(val: serde_json::Value) -> Result<IncomingUpdate, String> {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let job: BoxedDecodeJob = Box::new(move || {
        let _ = reply_tx.send(build_incoming_from_value(val));
    });
    decoder_tx()
        .send(job)
        .map_err(|_| "vmbot-rs decoder thread terminated".to_owned())?;
    reply_rx
        .await
        .map_err(|_| "vmbot-rs decoder thread dropped reply".to_owned())?
}

/// Stack-safely deserialize any large Bot API type `T` from a [`serde_json::Value`].
pub async fn decode_large_value<T>(value: serde_json::Value) -> Result<Box<T>, Error>
where
    T: DeserializeOwned + Send + 'static,
{
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let job: BoxedDecodeJob = Box::new(move || {
        let res = serde_json::from_value::<T>(value)
            .map(Box::new)
            .map_err(|e| Error::Decode(e.to_string()));
        let _ = reply_tx.send(res);
    });
    decoder_tx()
        .send(job)
        .map_err(|_| Error::Decode("vmbot-rs decoder thread terminated".into()))?;
    reply_rx
        .await
        .map_err(|_| Error::Decode("vmbot-rs decoder thread dropped reply".into()))?
}

/// Invoke a Bot API `method` returning a potentially large struct `T` (such as
/// `ChatFullInfo` or `Message`) with stack-safe JSON decoding.
pub async fn call_stack_safe<P, T>(
    bot: &Bot,
    method: &'static str,
    params: &P,
) -> Result<Box<T>, Error>
where
    P: Serialize,
    T: DeserializeOwned + Send + 'static,
{
    let raw_val: serde_json::Value = bot.call(method, params).await?;
    decode_large_value(raw_val).await
}

async fn poll_updates_batch(
    bot: &Bot,
    params: &GetUpdatesParams,
) -> Result<Vec<IncomingUpdate>, Error> {
    let raw_items: Vec<serde_json::Value> = bot.call("getUpdates", params).await?;
    if raw_items.is_empty() {
        return Ok(Vec::new());
    }
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let job: BoxedDecodeJob = Box::new(move || {
        let mut out = Vec::with_capacity(raw_items.len());
        let mut err = None;
        for val in raw_items {
            match build_incoming_from_value(val) {
                Ok(u) => out.push(u),
                Err(e) => {
                    err = Some(Error::Decode(e));
                    break;
                }
            }
        }
        let _ = reply_tx.send(match err {
            Some(e) => Err(e),
            None => Ok(out),
        });
    });
    decoder_tx()
        .send(job)
        .map_err(|_| Error::Decode("vmbot-rs decoder thread terminated".into()))?;
    reply_rx
        .await
        .map_err(|_| Error::Decode("vmbot-rs decoder thread dropped reply".into()))?
}

// ---------------------------------------------------------------------------
// Selective Idempotent Retry Transport + Bot Token Redaction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub allowed_methods: Vec<&'static str>,
}

impl RetryPolicy {
    pub fn idempotent_moderation() -> Self {
        Self {
            max_attempts: 3,
            initial_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(3),
            allowed_methods: vec![
                "getMe",
                "getChat",
                "getChatAdministrators",
                "getChatMember",
                "deleteMessage",
                "banChatMember",
                "unbanChatMember",
                "restrictChatMember",
                "banChatSenderChat",
                "unbanChatSenderChat",
            ],
        }
    }

    pub fn allows(&self, method: &str) -> bool {
        self.allowed_methods.contains(&method)
    }
}

#[derive(Deserialize)]
struct RetryProbeEnvelope {
    ok: bool,
    error_code: Option<i64>,
    parameters: Option<RetryProbeParams>,
}

#[derive(Deserialize)]
struct RetryProbeParams {
    retry_after: Option<u64>,
}

fn classify_retryable_envelope(raw: &str) -> Option<Option<Duration>> {
    let parsed: RetryProbeEnvelope = serde_json::from_str(raw).ok()?;
    if parsed.ok {
        return None;
    }
    match parsed.error_code {
        Some(429) => Some(
            parsed
                .parameters
                .and_then(|p| p.retry_after)
                .map(Duration::from_secs),
        ),
        Some(code) if (500..600).contains(&code) => Some(None),
        _ => None,
    }
}

/// [`Transport`] decorator adding Bot Token error redaction and selective
/// exponential-backoff retries on 429 (`retry_after`), 5xx, and transient network failures.
pub struct RetryTransport<T> {
    inner: T,
    bot_token: String,
    policy: RetryPolicy,
}

impl<T: Transport> RetryTransport<T> {
    pub fn new(inner: T, bot_token: impl Into<String>, policy: RetryPolicy) -> Self {
        Self {
            inner,
            bot_token: bot_token.into(),
            policy,
        }
    }

    pub fn idempotent_moderation(inner: T, bot_token: impl Into<String>) -> Self {
        Self::new(inner, bot_token, RetryPolicy::idempotent_moderation())
    }

    fn redact_error(&self, err: Error) -> Error {
        if self.bot_token.is_empty() {
            return err;
        }
        match err {
            Error::Transport(msg) => Error::Transport(msg.replace(&self.bot_token, "<redacted>")),
            other => other,
        }
    }
}

impl<T: Transport> Transport for RetryTransport<T> {
    fn send(&self, call: &Call) -> BoxFuture<'_, Result<String, Error>> {
        let max_attempts = if self.policy.allows(call.method) {
            self.policy.max_attempts.max(1)
        } else {
            1
        };
        let call_owned = call.clone();

        Box::pin(async move {
            let mut delay = self.policy.initial_delay.max(Duration::from_millis(5));
            let mut attempt = 0usize;
            loop {
                attempt += 1;
                match self.inner.send(&call_owned).await {
                    Ok(raw) => {
                        if attempt < max_attempts
                            && let Some(retry_after_opt) = classify_retryable_envelope(&raw)
                        {
                            let wait = retry_after_opt.unwrap_or(delay).min(self.policy.max_delay);
                            tokio::time::sleep(wait).await;
                            delay = (delay * 2).min(self.policy.max_delay);
                            continue;
                        }
                        return Ok(raw);
                    }
                    Err(err) => {
                        let redacted = self.redact_error(err);
                        if attempt >= max_attempts {
                            return Err(redacted);
                        }
                        match redacted {
                            Error::RateLimited { retry_after } => {
                                let wait = retry_after.unwrap_or(delay).min(self.policy.max_delay);
                                tokio::time::sleep(wait).await;
                                delay = (delay * 2).min(self.policy.max_delay);
                            }
                            Error::Transport(_) => {
                                tokio::time::sleep(delay).await;
                                delay = (delay * 2).min(self.policy.max_delay);
                            }
                            other => return Err(other),
                        }
                    }
                }
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Bounded Update Dispatcher, Long Polling, and Webhook Ingestor
// ---------------------------------------------------------------------------

/// Trait implemented by [`crate::guard::GuardService`] to handle incoming updates.
pub trait UpdateProcessor: Send + Sync + 'static {
    fn process_update<'a>(
        &'a self,
        upd: IncomingUpdate,
    ) -> Pin<Box<dyn Future<Output = Result<(), Error>> + Send + 'a>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueError {
    Full,
    Closed,
}

/// Bounded worker pool processing queued updates up to `workers` concurrently.
pub struct Dispatcher {
    tx: mpsc::Sender<IncomingUpdate>,
    closed: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
    drained: Arc<Notify>,
    coordinator: JoinHandle<()>,
}

impl Dispatcher {
    pub fn new<P: UpdateProcessor>(
        processor: Arc<P>,
        workers: usize,
        queue_size: usize,
        handler_timeout: Duration,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<IncomingUpdate>(queue_size.max(1));
        let semaphore = Arc::new(Semaphore::new(workers.max(1)));
        let closed = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let drained = Arc::new(Notify::new());

        let loop_in_flight = in_flight.clone();
        let loop_drained = drained.clone();
        let loop_closed = closed.clone();

        let coordinator = tokio::spawn(async move {
            loop {
                let Ok(permit) = semaphore.clone().acquire_owned().await else {
                    break;
                };
                let Some(upd) = rx.recv().await else {
                    drop(permit);
                    break;
                };
                loop_in_flight.fetch_add(1, Ordering::SeqCst);
                let proc_clone = processor.clone();
                let worker_in_flight = loop_in_flight.clone();
                let worker_drained = loop_drained.clone();

                tokio::spawn(async move {
                    let update_id = upd.update_id();
                    let task_res = tokio::spawn(async move {
                        if handler_timeout.is_zero() {
                            proc_clone.process_update(upd).await
                        } else {
                            match tokio::time::timeout(
                                handler_timeout,
                                proc_clone.process_update(upd),
                            )
                            .await
                            {
                                Ok(res) => res,
                                Err(_) => Err(Error::Transport(format!(
                                    "update handler timed out after {handler_timeout:?}"
                                ))),
                            }
                        }
                    })
                    .await;

                    match task_res {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            warn!(update_id, error = %err, "update handler returned error");
                        }
                        Err(join_err) => {
                            warn!(update_id, error = %join_err, "update worker panicked/aborted");
                        }
                    }

                    drop(permit);
                    if worker_in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
                        worker_drained.notify_waiters();
                    }
                });
            }

            loop_closed.store(true, Ordering::SeqCst);
            if loop_in_flight.load(Ordering::SeqCst) == 0 {
                loop_drained.notify_waiters();
            }
        });

        Self {
            tx,
            closed,
            in_flight,
            drained,
            coordinator,
        }
    }

    pub async fn enqueue(&self, upd: IncomingUpdate) -> Result<(), EnqueueError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(EnqueueError::Closed);
        }
        self.tx.send(upd).await.map_err(|_| EnqueueError::Closed)
    }

    pub fn try_enqueue(&self, upd: IncomingUpdate) -> Result<(), EnqueueError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(EnqueueError::Closed);
        }
        self.tx.try_send(upd).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => EnqueueError::Full,
            mpsc::error::TrySendError::Closed(_) => EnqueueError::Closed,
        })
    }

    pub async fn shutdown(self, grace: Duration) -> bool {
        self.closed.store(true, Ordering::SeqCst);
        let Self {
            tx,
            in_flight,
            drained,
            coordinator,
            ..
        } = self;
        drop(tx);

        let wait_fut = async move {
            let _ = coordinator.await;
            loop {
                let notified = drained.notified();
                if in_flight.load(Ordering::SeqCst) == 0 {
                    break;
                }
                notified.await;
            }
        };
        tokio::time::timeout(grace, wait_fut).await.is_ok()
    }
}

/// Run long polling (`getUpdates`) feeding `Dispatcher` until `shutdown` resolves.
pub async fn run_polling<P, S>(
    bot: &Bot,
    processor: Arc<P>,
    workers: usize,
    queue_size: usize,
    handler_timeout: Duration,
    allowed_updates: &[UpdateKind],
    shutdown: S,
) -> Result<(), Error>
where
    P: UpdateProcessor,
    S: Future<Output = ()> + Send,
{
    let dispatcher = Dispatcher::new(processor, workers, queue_size, handler_timeout);
    let allowed_names: Vec<String> = allowed_updates
        .iter()
        .map(|k| k.as_str().to_owned())
        .collect();
    let mut shutdown = pin!(shutdown);
    let mut offset: Option<i64> = None;
    let initial_backoff = Duration::from_millis(250);
    let max_backoff = Duration::from_secs(15);
    let mut backoff = initial_backoff;

    loop {
        let mut params = GetUpdatesParams::new()
            .limit(100)
            .timeout(25)
            .allowed_updates(allowed_names.clone());
        if let Some(next) = offset {
            params = params.offset(next);
        }

        let poll_res = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            res = poll_updates_batch(bot, &params) => res,
        };

        match poll_res {
            Ok(batch) => {
                backoff = initial_backoff;
                if batch.is_empty() {
                    tokio::task::yield_now().await;
                    continue;
                }
                for item in batch {
                    offset = Some(item.update_id() + 1);
                    tokio::select! {
                        biased;
                        _ = &mut shutdown => {
                            let _ = dispatcher.shutdown(Duration::from_secs(10)).await;
                            return Ok(());
                        }
                        enq = dispatcher.enqueue(item) => {
                            if enq.is_err() {
                                let _ = dispatcher.shutdown(Duration::from_secs(10)).await;
                                return Ok(());
                            }
                        }
                    }
                }
                tokio::task::yield_now().await;
            }
            Err(err) => {
                if let Error::Api { code, .. } = &err
                    && (*code == 401 || *code == 404)
                {
                    let _ = dispatcher.shutdown(Duration::from_secs(10)).await;
                    return Err(err);
                }
                let wait = err.retry_after().unwrap_or(backoff).min(max_backoff);
                warn!(wait_ms = wait.as_millis() as u64, error = %err, "getUpdates failed; backing off");
                tokio::select! {
                    biased;
                    _ = &mut shutdown => break,
                    _ = tokio::time::sleep(wait) => {}
                }
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }

    let _ = dispatcher.shutdown(Duration::from_secs(10)).await;
    Ok(())
}

/// Structured HTTP-mappable error returned by [`WebhookIngestor::ingest`].
#[derive(Debug)]
pub enum WebhookError {
    Unauthorized,
    PayloadTooLarge,
    InvalidJson(String),
    QueueFull,
    QueueClosed,
}

impl WebhookError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::PayloadTooLarge => 413,
            Self::InvalidJson(_) => 400,
            Self::QueueFull | Self::QueueClosed => 503,
        }
    }
}

impl std::fmt::Display for WebhookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("invalid or missing webhook secret token"),
            Self::PayloadTooLarge => f.write_str("webhook payload exceeds maximum body size"),
            Self::InvalidJson(msg) => write!(f, "invalid telegram update JSON: {msg}"),
            Self::QueueFull => f.write_str("update queue full"),
            Self::QueueClosed => f.write_str("update queue closed"),
        }
    }
}

/// `AckAfterEnqueue` webhook processor with constant-time secret verification.
pub struct WebhookIngestor {
    dispatcher: Dispatcher,
    secret_token: String,
    max_body_bytes: usize,
}

impl WebhookIngestor {
    pub fn new<P: UpdateProcessor>(
        processor: Arc<P>,
        secret_token: impl Into<String>,
        workers: usize,
        queue_size: usize,
        handler_timeout: Duration,
    ) -> Self {
        Self {
            dispatcher: Dispatcher::new(processor, workers, queue_size, handler_timeout),
            secret_token: secret_token.into(),
            max_body_bytes: DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        }
    }

    pub fn with_max_body_bytes(mut self, max_bytes: usize) -> Self {
        self.max_body_bytes = max_bytes.max(1024);
        self
    }

    pub async fn ingest(
        &self,
        provided_secret: Option<&str>,
        body: &[u8],
    ) -> Result<(), WebhookError> {
        if !self.secret_token.is_empty() {
            let Some(provided) = provided_secret else {
                return Err(WebhookError::Unauthorized);
            };
            if !constant_time_eq(self.secret_token.as_bytes(), provided.as_bytes()) {
                return Err(WebhookError::Unauthorized);
            }
        }
        if body.len() > self.max_body_bytes {
            return Err(WebhookError::PayloadTooLarge);
        }
        let upd = decode_update_bytes(body.to_vec())
            .await
            .map_err(WebhookError::InvalidJson)?;

        self.dispatcher.try_enqueue(upd).map_err(|e| match e {
            EnqueueError::Full => WebhookError::QueueFull,
            EnqueueError::Closed => WebhookError::QueueClosed,
        })
    }

    pub async fn shutdown(self, grace: Duration) -> bool {
        self.dispatcher.shutdown(grace).await
    }
}

pub fn constant_time_eq(expected: &[u8], provided: &[u8]) -> bool {
    if expected.len() != provided.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in expected.iter().zip(provided.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Local HTTP Fake Telegram Bot API Server for Real-Transport E2E Testing
// ---------------------------------------------------------------------------

#[cfg(test)]
pub mod testkit {
    use std::collections::{HashMap, VecDeque};
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path, State};
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use serde::Serialize;
    use tokio::net::TcpListener;

    type MethodHandler =
        Arc<dyn Fn(&serde_json::Value) -> (u16, serde_json::Value) + Send + Sync + 'static>;

    #[derive(Clone, Default)]
    pub struct FakeTelegramServer {
        state: Arc<Mutex<ServerState>>,
        base_url: String,
    }

    #[derive(Default)]
    struct ServerState {
        recorded: Vec<(String, serde_json::Value)>,
        queues: HashMap<String, VecDeque<(u16, serde_json::Value)>>,
        handlers: HashMap<String, MethodHandler>,
    }

    impl FakeTelegramServer {
        pub async fn start() -> Self {
            let state = Arc::new(Mutex::new(ServerState::default()));
            let router = Router::new()
                .route("/bot{token}/{method}", post(handle_bot_call))
                .with_state(state.clone());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });
            Self {
                state,
                base_url: format!("http://{addr}"),
            }
        }

        pub fn base_url(&self) -> &str {
            &self.base_url
        }

        pub fn enqueue_ok<V: Serialize>(&self, method: &str, result: V) {
            let env = serde_json::json!({
                "ok": true,
                "result": serde_json::to_value(result).unwrap(),
            });
            let mut guard = self.state.lock().unwrap();
            guard
                .queues
                .entry(method.to_owned())
                .or_default()
                .push_back((200, env));
        }

        pub fn enqueue_api_error(&self, method: &str, code: u16, description: &str) {
            let env = serde_json::json!({
                "ok": false,
                "error_code": code,
                "description": description,
            });
            let mut guard = self.state.lock().unwrap();
            guard
                .queues
                .entry(method.to_owned())
                .or_default()
                .push_back((code, env));
        }

        pub fn enqueue_rate_limit(&self, method: &str, retry_after_secs: u64) {
            let env = serde_json::json!({
                "ok": false,
                "error_code": 429,
                "description": "Too Many Requests",
                "parameters": { "retry_after": retry_after_secs }
            });
            let mut guard = self.state.lock().unwrap();
            guard
                .queues
                .entry(method.to_owned())
                .or_default()
                .push_back((429, env));
        }

        pub fn on_method<F>(&self, method: &str, responder: F)
        where
            F: Fn(&serde_json::Value) -> serde_json::Value + Send + Sync + 'static,
        {
            let wrapped: MethodHandler = Arc::new(move |body| {
                (
                    200,
                    serde_json::json!({
                        "ok": true,
                        "result": responder(body),
                    }),
                )
            });
            let mut guard = self.state.lock().unwrap();
            guard.handlers.insert(method.to_owned(), wrapped);
        }

        pub fn calls_for(&self, method: &str) -> Vec<serde_json::Value> {
            let guard = self.state.lock().unwrap();
            guard
                .recorded
                .iter()
                .filter(|(m, _)| m == method)
                .map(|(_, b)| b.clone())
                .collect()
        }
    }

    async fn handle_bot_call(
        State(state): State<Arc<Mutex<ServerState>>>,
        Path((_token, method)): Path<(String, String)>,
        body: Bytes,
    ) -> impl IntoResponse {
        let parsed: serde_json::Value =
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        let (status, payload) = {
            let mut guard = state.lock().unwrap();
            guard.recorded.push((method.clone(), parsed.clone()));
            if let Some(q) = guard.queues.get_mut(&method)
                && let Some(item) = q.pop_front()
            {
                item
            } else if let Some(h) = guard.handlers.get(&method).cloned() {
                h(&parsed)
            } else {
                (
                    404,
                    serde_json::json!({
                        "ok": false,
                        "error_code": 404,
                        "description": format!("unmocked method {method}")
                    }),
                )
            }
        };

        (
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            [(header::CONTENT_TYPE, "application/json")],
            payload.to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use tgbot_rs::methods::{GetMeParams, SendMessageParams};
    use tgbot_rs::transport::HttpTransport;

    use super::testkit::FakeTelegramServer;
    use super::*;

    #[tokio::test]
    async fn retry_transport_retries_429_and_redacts_bot_token_on_network_failure() {
        let srv = FakeTelegramServer::start().await;
        srv.enqueue_rate_limit("getMe", 0);
        srv.enqueue_ok(
            "getMe",
            serde_json::json!({
                "id": 99,
                "is_bot": true,
                "first_name": "vmbot-rs"
            }),
        );

        let token = "777888:SECRET_TOKEN_SHOULD_NOT_LEAK";
        let http = HttpTransport::with_endpoint(srv.base_url(), token);
        let retry = RetryTransport::new(
            http,
            token,
            RetryPolicy {
                max_attempts: 3,
                initial_delay: Duration::from_millis(5),
                max_delay: Duration::from_millis(20),
                ..RetryPolicy::idempotent_moderation()
            },
        );
        let bot = Bot::with_transport(token, Arc::new(retry));

        let me = bot.get_me(&GetMeParams::new()).await.unwrap();
        assert_eq!(me.id, 99);
        assert_eq!(srv.calls_for("getMe").len(), 2);

        // Point transport at closed port `127.0.0.1:1` and verify token is redacted from reqwest URL error!
        let dead_http = HttpTransport::with_endpoint("http://127.0.0.1:1", token);
        let dead_retry = RetryTransport::new(
            dead_http,
            token,
            RetryPolicy {
                max_attempts: 1,
                initial_delay: Duration::from_millis(5),
                max_delay: Duration::from_millis(5),
                allowed_methods: vec![],
            },
        );
        let dead_bot = Bot::with_transport(token, Arc::new(dead_retry));
        let err = dead_bot
            .send_message(&SendMessageParams::new(42i64, "ping"))
            .await
            .unwrap_err();
        let rendered = err.to_string();
        assert!(
            !rendered.contains(token),
            "bot token leaked in error string: {rendered}"
        );
    }
}

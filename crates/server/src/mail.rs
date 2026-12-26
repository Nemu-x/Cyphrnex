//! Sending email: invitations, and notices about changes to an account.
//!
//! Notices follow the log of events. So nothing has to remember to send them, they exist
//! only for changes that really happened, and survive a restart. Messages never contain
//! anything from a vault.

use std::time::Duration;

use axum::{Json, extract::State, http::StatusCode};
use cyphrnex_protocol::{MailLanguage, MailSettings, MailState, SaveMailSettings};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::Mailbox,
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
        extension::ClientId,
    },
};
use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AppState,
    access::{Administrator, ConfirmedAdministrator},
    error::ApiError,
    events::{Event, Kind},
    secret::{InstallationSecret, Purpose},
};

const TIMEOUT: Duration = Duration::from_secs(15);
const INTERVAL: Duration = Duration::from_secs(20);
/// Notices for one round, so that a flood does not hold up a connection for ever.
const BATCH: i64 = 50;

/// What a message is about.
#[derive(Clone, Copy)]
enum Text {
    Test,
    Invitation,
    PasswordChanged,
    RecoveryCodeRenewed,
    AccountRecovered,
    FactorsChanged,
    FactorsReset,
    WrongSecondFactor,
}

impl Text {
    /// The events that people hear about. Everything else is only in the log.
    fn of(kind: &str) -> Option<Self> {
        Some(match kind {
            "passwordChanged" => Self::PasswordChanged,
            "recoveryCodeRenewed" => Self::RecoveryCodeRenewed,
            "accountRecovered" => Self::AccountRecovered,
            "factorsChanged" => Self::FactorsChanged,
            "factorsReset" => Self::FactorsReset,
            "wrongSecondFactor" => Self::WrongSecondFactor,
            _ => return None,
        })
    }

    /// Subject and first paragraph.
    const fn words(self, language: MailLanguage) -> (&'static str, &'static str) {
        match (language, self) {
            (MailLanguage::En, Self::Test) => (
                "Email works",
                "This is a test. Cyphrnex can send email through this server.",
            ),
            (MailLanguage::En, Self::Invitation) => (
                "Your invitation to the password vault",
                "You can create an account for the password vault of your company. Open the address \
                 below, enter your email address and this code. It is valid for seven days.",
            ),
            (MailLanguage::En, Self::PasswordChanged) => (
                "Your master password was changed",
                "The master password of your account was changed.",
            ),
            (MailLanguage::En, Self::RecoveryCodeRenewed) => (
                "Your recovery code was replaced",
                "Your account has a new recovery code. The old one does not work any more.",
            ),
            (MailLanguage::En, Self::AccountRecovered) => (
                "Your account was recovered",
                "Someone used your recovery code and set a new master password. All sessions ended.",
            ),
            (MailLanguage::En, Self::FactorsChanged) => (
                "Your second factors were changed",
                "An authenticator app, a passkey or backup codes of your account were changed.",
            ),
            (MailLanguage::En, Self::FactorsReset) => (
                "Your second factors were removed",
                "An administrator removed all second factors of your account.",
            ),
            (MailLanguage::En, Self::WrongSecondFactor) => (
                "Wrong code after your master password",
                "Someone entered your master password correctly, but not the second factor.",
            ),
            (MailLanguage::Ru, Self::Test) => (
                "Почта работает",
                "Это проверка. Cyphrnex может отправлять письма через этот сервер.",
            ),
            (MailLanguage::Ru, Self::Invitation) => (
                "Приглашение в хранилище паролей",
                "Вы можете создать аккаунт в хранилище паролей вашей компании. Откройте \
                 адрес ниже, введите свою почту и этот код. Он действует семь дней.",
            ),
            (MailLanguage::Ru, Self::PasswordChanged) => (
                "Ваш мастер-пароль изменён",
                "Мастер-пароль вашего аккаунта был изменён.",
            ),
            (MailLanguage::Ru, Self::RecoveryCodeRenewed) => (
                "Ваш код восстановления заменён",
                "У вашего аккаунта новый код восстановления. Старый больше не действует.",
            ),
            (MailLanguage::Ru, Self::AccountRecovered) => (
                "Доступ к вашему аккаунту восстановлен",
                "Кто-то использовал ваш код восстановления и задал новый мастер-пароль. Все сеансы \
                 завершены.",
            ),
            (MailLanguage::Ru, Self::FactorsChanged) => (
                "Ваш второй фактор изменён",
                "Изменено приложение-аутентификатор, passkey или резервные коды вашего аккаунта.",
            ),
            (MailLanguage::Ru, Self::FactorsReset) => (
                "Ваш второй фактор удалён",
                "Администратор удалил все вторые факторы вашего аккаунта.",
            ),
            (MailLanguage::Ru, Self::WrongSecondFactor) => (
                "Неверный код после вашего мастер-пароля",
                "Кто-то правильно ввёл ваш мастер-пароль, но не прошёл проверку второго фактора.",
            ),
        }
    }

    const fn advice(self, language: MailLanguage) -> &'static str {
        match (language, self) {
            (_, Self::Test) => "",
            (MailLanguage::En, Self::Invitation) => {
                "Nobody will ever ask you for your master password by email."
            }
            (MailLanguage::Ru, Self::Invitation) => {
                "Никто и никогда не спросит ваш мастер-пароль в письме."
            }
            (MailLanguage::En, Self::WrongSecondFactor) => {
                "If this was not you, change your master password now and tell an administrator. \
                 Open the vault as usual, this message contains no link on purpose."
            }
            (MailLanguage::Ru, Self::WrongSecondFactor) => {
                "Если это были не вы, сейчас же смените мастер-пароль и сообщите администратору. \
                 Откройте хранилище как обычно: ссылки в этом письме нет намеренно."
            }
            (MailLanguage::En, _) => {
                "If this was not you, tell an administrator at once. Open the vault as usual, this \
                 message contains no link on purpose."
            }
            (MailLanguage::Ru, _) => {
                "Если это были не вы, сразу сообщите администратору. Откройте хранилище как обычно: \
                 ссылки в этом письме нет намеренно."
            }
        }
    }
}

/// How to reach the mail server.
struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    sender: Mailbox,
    language: MailLanguage,
}

/// Why a message was not sent. Without details, which can contain addresses.
#[derive(Debug)]
pub(crate) enum MailError {
    /// Trying again is useless.
    Refused,
    /// The mail server cannot be reached or wants to wait.
    Later,
}

impl Mailer {
    fn new(
        settings: &MailSettings,
        password: Option<&str>,
        origin: &str,
    ) -> Result<Self, ApiError> {
        let sender = settings.sender.parse().map_err(|_| ApiError::BadRequest)?;
        let parameters =
            TlsParameters::new(settings.host.clone()).map_err(|_| ApiError::Internal)?;
        let name = origin.split_once("://").map_or(origin, |(_, host)| host);
        let name = name.split(':').next().unwrap_or(name).to_owned();
        // "dangerous" only without the encryption that the next line requires.
        let mut transport =
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(settings.host.clone())
                .tls(if settings.starts_plain {
                    Tls::Required(parameters)
                } else {
                    Tls::Wrapper(parameters)
                })
                .port(settings.port)
                .hello_name(ClientId::Domain(name))
                .timeout(Some(TIMEOUT));
        if let Some(password) = password {
            transport = transport.credentials(Credentials::new(
                settings.username.clone(),
                password.to_owned(),
            ));
        }
        Ok(Self {
            transport: transport.build(),
            sender,
            language: settings.language,
        })
    }

    async fn load(state: &AppState) -> Result<Option<Self>, ApiError> {
        let row = sqlx::query("SELECT * FROM mail_settings")
            .fetch_optional(&state.pool)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let settings = settings_from(&row)?;
        let password = open(&state.secret, row.try_get("password")?)?;
        let password = password.as_ref().map(|password| password.as_str());
        Self::new(&settings, password, &state.origin).map(Some)
    }

    async fn send(&self, to: &str, text: Text, middle: &str) -> Result<(), MailError> {
        let (subject, first) = text.words(self.language);
        let paragraphs = [first, middle, text.advice(self.language)];
        let body = paragraphs
            .into_iter()
            .filter(|paragraph| !paragraph.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n");
        let message = Message::builder()
            .from(self.sender.clone())
            .to(to.parse().map_err(|_| MailError::Refused)?)
            .subject(format!("Cyphrnex: {subject}"))
            // Out of office replies would go to whoever reads the sender's mailbox.
            .raw_header(lettre::message::header::HeaderValue::new(
                lettre::message::header::HeaderName::new_from_ascii_str("Auto-Submitted"),
                "auto-generated".to_owned(),
            ))
            .body(format!("{body}\n"))
            .map_err(|_| MailError::Refused)?;
        // The library waits for each answer, but not for the whole conversation.
        match tokio::time::timeout(TIMEOUT * 2, self.transport.send(message)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(error)) if error.is_permanent() => Err(MailError::Refused),
            _ => Err(MailError::Later),
        }
    }
}

fn settings_from(row: &PgRow) -> Result<MailSettings, ApiError> {
    Ok(MailSettings {
        host: row.try_get("host")?,
        port: u16::try_from(row.try_get::<i32, _>("port")?).map_err(|_| ApiError::Internal)?,
        starts_plain: row.try_get("starts_plain")?,
        username: row.try_get("username")?,
        sender: row.try_get("sender")?,
        language: match row.try_get("language")? {
            "ru" => MailLanguage::Ru,
            _ => MailLanguage::En,
        },
    })
}

fn open(
    secret: &InstallationSecret,
    sealed: Option<Vec<u8>>,
) -> Result<Option<Zeroizing<String>>, ApiError> {
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    let password = secret.open(Purpose::Mail, &sealed, Uuid::nil())?;
    let password = std::str::from_utf8(&password).map_err(|_| ApiError::Internal)?;
    Ok(Some(Zeroizing::new(password.to_owned())))
}

pub(crate) async fn read(
    State(state): State<AppState>,
    _: Administrator,
) -> Result<Json<MailState>, ApiError> {
    let row = sqlx::query("SELECT * FROM mail_settings")
        .fetch_optional(&state.pool)
        .await?;
    let failed = row.as_ref().map(|row| row.try_get("failed")).transpose()?;
    Ok(Json(MailState {
        settings: row.as_ref().map(settings_from).transpose()?,
        failed: failed.unwrap_or_default(),
    }))
}

/// Changes the settings, after a test message to the administrator was accepted.
pub(crate) async fn save(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
    Json(body): Json<SaveMailSettings>,
) -> Result<StatusCode, ApiError> {
    let mut settings = body.settings;
    for text in [
        &mut settings.host,
        &mut settings.username,
        &mut settings.sender,
    ] {
        *text = text.trim().to_owned();
    }
    let valid = (1..=253).contains(&settings.host.len())
        && settings
            .host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && settings.port > 0
        && settings.username.len() <= 320
        && (3..=320).contains(&settings.sender.len());
    if !valid {
        return Err(ApiError::BadRequest);
    }

    let stored = sqlx::query("SELECT * FROM mail_settings")
        .fetch_optional(&state.pool)
        .await?;
    let sealed: Option<Vec<u8>> = if settings.username.is_empty() {
        None
    } else if let Some(password) = body.password.as_ref().filter(|p| !p.is_empty()) {
        let sealed = state
            .secret
            .seal(Purpose::Mail, password.as_bytes(), Uuid::nil())?;
        Some(sealed)
    } else {
        // A stored password is never sent to another server than the one it was meant for.
        let row = stored.ok_or(ApiError::BadRequest)?;
        let known = settings_from(&row)?;
        if (&known.host, known.port, &known.username)
            != (&settings.host, settings.port, &settings.username)
        {
            return Err(ApiError::BadRequest);
        }
        Some(
            row.try_get::<Option<Vec<u8>>, _>("password")?
                .ok_or(ApiError::BadRequest)?,
        )
    };
    let password = open(&state.secret, sealed.clone())?;
    let password = password.as_ref().map(|password| password.as_str());
    let mailer = Mailer::new(&settings, password, &state.origin)?;
    let own: String = sqlx::query_scalar("SELECT email FROM accounts WHERE id = $1")
        .bind(administrator.id())
        .fetch_one(&state.pool)
        .await?;
    mailer
        .send(&own, Text::Test, "")
        .await
        .map_err(|_| ApiError::MailUnavailable)?;

    let mut transaction = state.pool.begin().await?;
    // Nobody wants notices about what happened before.
    sqlx::query(
        "INSERT INTO mail_settings
            (host, port, starts_plain, username, password, sender, language, last_event)
         VALUES ($1, $2, $3, $4, $5, $6, $7, (SELECT coalesce(max(id), 0) FROM events))
         ON CONFLICT (single) DO UPDATE SET host = excluded.host, port = excluded.port,
            starts_plain = excluded.starts_plain, username = excluded.username,
            password = excluded.password, sender = excluded.sender, language = excluded.language,
            failed = false",
    )
    .bind(&settings.host)
    .bind(i32::from(settings.port))
    .bind(settings.starts_plain)
    .bind(&settings.username)
    .bind(sealed)
    .bind(&settings.sender)
    .bind(match settings.language {
        MailLanguage::En => "en",
        MailLanguage::Ru => "ru",
    })
    .execute(&mut *transaction)
    .await?;
    Event::by(administrator.id(), Kind::MailChanged)
        .name(&settings.host)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn remove(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let host: String = sqlx::query_scalar("DELETE FROM mail_settings RETURNING host")
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(ApiError::NotFound)?;
    Event::by(administrator.id(), Kind::MailRemoved)
        .name(&host)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Sends the code of an invitation. Returns whether the mail server accepted it: the
/// administrator hands the code over in another way otherwise.
pub(crate) async fn send_invitation(state: &AppState, email: &str, code: &str) -> bool {
    let mailer = match Mailer::load(state).await {
        Ok(Some(mailer)) => mailer,
        Ok(None) => return false,
        Err(_) => {
            tracing::error!("the settings for email are not usable");
            return false;
        }
    };
    // The code is not part of the address, where it would end up in logs and histories.
    let middle = format!("{}\n\n{code}", state.origin);
    let result = mailer.send(email, Text::Invitation, &middle).await;
    if let Err(error) = &result {
        tracing::warn!(?error, "an invitation could not be sent");
    }
    note(&state.pool, result.is_err()).await;
    result.is_ok()
}

/// Sends the notices that are due. If the mail server is away, they wait for a day.
pub async fn send_notices(state: &AppState) -> Result<(), sqlx::Error> {
    let last: Option<i64> = sqlx::query_scalar("SELECT last_event FROM mail_settings")
        .fetch_optional(&state.pool)
        .await?;
    let Some(last) = last else { return Ok(()) };
    // Numbers are given out before a transaction ends, so the newest events have to wait
    // until no earlier one can appear any more.
    // A wrong second factor can happen many times. Once an hour is enough.
    let rows = sqlx::query(
        "SELECT e.id, e.kind, to_char(e.at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS at, a.email
         FROM events e
         LEFT JOIN accounts a ON NOT a.disabled
            AND e.kind IN ('passwordChanged', 'recoveryCodeRenewed', 'accountRecovered',
                'factorsChanged', 'factorsReset', 'wrongSecondFactor')
            AND a.id = CASE WHEN e.kind = 'factorsReset' THEN e.subject_id ELSE e.actor_id END
            AND e.at > now() - interval '1 day'
            AND NOT EXISTS (SELECT 1 FROM events earlier
                WHERE e.kind = 'wrongSecondFactor' AND earlier.kind = e.kind
                  AND earlier.actor_id = e.actor_id AND earlier.id < e.id
                  AND earlier.at > e.at - interval '1 hour')
         WHERE e.id > $1 AND e.at < now() - interval '10 seconds'
         ORDER BY e.id LIMIT $2",
    )
    .bind(last)
    .bind(BATCH)
    .fetch_all(&state.pool)
    .await?;
    let Some(newest) = rows.last() else {
        return Ok(());
    };
    let newest: i64 = newest.try_get("id")?;

    let mut mailer = None;
    for row in &rows {
        let Some(email) = row.try_get::<Option<String>, _>("email")? else {
            continue;
        };
        let Some(text) = Text::of(row.try_get("kind")?) else {
            continue;
        };
        if mailer.is_none() {
            mailer = Mailer::load(state).await.ok().flatten();
        }
        let Some(mailer) = &mailer else {
            tracing::error!("the settings for email are not usable");
            return Ok(());
        };
        let id: i64 = row.try_get("id")?;
        let time: String = row.try_get("at")?;
        let result = mailer.send(&email, text, &format!("{time} UTC")).await;
        note(&state.pool, result.is_err()).await;
        match result {
            Ok(()) => {}
            Err(MailError::Refused) => tracing::warn!("the mail server refused a notice"),
            Err(MailError::Later) => {
                tracing::warn!("the mail server does not answer, notices wait");
                return Ok(());
            }
        }
        // After each message, so that none is sent twice after an interruption.
        handled(&state.pool, id).await?;
    }
    handled(&state.pool, newest).await
}

/// Administrators see that something is wrong with the mail server.
async fn note(pool: &PgPool, failed: bool) {
    let result = sqlx::query("UPDATE mail_settings SET failed = $1 WHERE failed <> $1")
        .bind(failed)
        .execute(pool)
        .await;
    if result.is_err() {
        tracing::error!("the state of the email could not be stored");
    }
}

async fn handled(pool: &PgPool, event: i64) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE mail_settings SET last_event = $1 WHERE last_event < $1")
        .bind(event)
        .execute(pool)
        .await
        .map(|_| ())
}

/// Sends notices as they come up. Never returns.
pub async fn run(state: AppState) {
    let mut interval = tokio::time::interval(INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        if send_notices(&state).await.is_err() {
            tracing::error!("reading the events for notices failed");
        }
    }
}

//! Sending email: invitations, and notices about changes to an account.
//!
//! Notices follow the log of events. So nothing has to remember to send them, they exist
//! only for changes that really happened, and survive a restart. Messages never contain
//! anything from a vault.

use std::time::Duration;

use axum::{Json, extract::State, http::StatusCode};
use cyphrnex_protocol::{
    MailApplication, MailLanguage, MailSettings, MailState, SaveMailSettings, Secret,
};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::Mailbox,
    transport::smtp::{
        authentication::{Credentials, Mechanism},
        client::{Tls, TlsParameters},
        extension::ClientId,
    },
};
use serde::Deserialize;
use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AppState,
    access::{Administrator, ConfirmedAdministrator},
    company::is_secure,
    error::ApiError,
    events::{Event, Kind},
    secret::{InstallationSecret, Purpose},
};

const TIMEOUT: Duration = Duration::from_secs(15);
const INTERVAL: Duration = Duration::from_secs(20);
/// Notices for one round, so that a flood does not hold up a connection for ever.
const BATCH: i64 = 50;
/// Notices to one person within an hour. More would only hide the important ones.
const MAX_HOURLY: i64 = 20;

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
    WrongPasskey,
    BackupCodeUsed,
    ConnectionCodeUsed,
    CompanySignInMissing,
    AccessRecoveryRequested,
    AccessRecoveryOpened,
    CertificateExpires,
    CertificateExpired,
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
            "wrongPasskey" => Self::WrongPasskey,
            "backupCodeUsed" => Self::BackupCodeUsed,
            "connectionCodeUsed" => Self::ConnectionCodeUsed,
            "companySignInMissing" => Self::CompanySignInMissing,
            "accessRecoveryRequested" => Self::AccessRecoveryRequested,
            "accessRecoveryOpened" => Self::AccessRecoveryOpened,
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
            (MailLanguage::En, Self::WrongPasskey) => (
                "Wrong passkey for your vault",
                "Someone signed in with your company account, or used a browser in which you are \
                 signed in, and tried to open your vault with a wrong passkey. It stayed closed.",
            ),
            (MailLanguage::En, Self::BackupCodeUsed) => (
                "A backup code was used",
                "Someone entered your master password and one of your backup codes. This code does \
                 not work any more.",
            ),
            (MailLanguage::En, Self::ConnectionCodeUsed) => (
                "A connection code was used",
                "Someone entered your master password and a code from your web vault, for example \
                 to connect the browser extension. This opened a new session.",
            ),
            (MailLanguage::En, Self::CompanySignInMissing) => (
                "Your master password without your company account",
                "Someone entered your master password correctly, but did not sign in with your \
                 company account first. This also happens if you forget that step.",
            ),
            (MailLanguage::En, Self::AccessRecoveryRequested) => (
                "Your organization wants to open your workspace",
                "A trustee of your organization asked to open your workspace. The records in it \
                 belong to the organization. Your personal vault is not part of this and cannot be \
                 opened this way.",
            ),
            (MailLanguage::En, Self::AccessRecoveryOpened) => (
                "Your organization opened your workspace",
                "A trustee of your organization can now read the records in your workspace for a \
                 limited time. Your personal vault is not part of this.",
            ),
            (MailLanguage::En, Self::CertificateExpires) => (
                "The certificate of your vault expires soon",
                "Nobody can open the vault any more after this time, unless the certificate is \
                 replaced:",
            ),
            (MailLanguage::En, Self::CertificateExpired) => (
                "The certificate of your vault has expired",
                "Browsers and applications refuse to open the vault, because its certificate \
                 expired:",
            ),
            (MailLanguage::Ru, Self::AccessRecoveryRequested) => (
                "Организация хочет открыть ваше рабочее пространство",
                "Доверенное лицо вашей организации запросило доступ к вашему рабочему \
                 пространству. Записи в нём принадлежат организации. Личного хранилища это не \
                 касается, и открыть его таким способом нельзя.",
            ),
            (MailLanguage::Ru, Self::AccessRecoveryOpened) => (
                "Организация открыла ваше рабочее пространство",
                "Доверенное лицо вашей организации на ограниченное время может читать записи в \
                 вашем рабочем пространстве. Личного хранилища это не касается.",
            ),
            (MailLanguage::Ru, Self::CertificateExpires) => (
                "Сертификат вашего хранилища скоро истечёт",
                "После этого времени хранилище никто не откроет, если не заменить сертификат:",
            ),
            (MailLanguage::Ru, Self::CertificateExpired) => (
                "Сертификат вашего хранилища истёк",
                "Браузеры и приложения не открывают хранилище, потому что его сертификат истёк:",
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
            (MailLanguage::Ru, Self::WrongPasskey) => (
                "Неверный passkey для вашего хранилища",
                "Кто-то вошёл через ваш аккаунт компании или в браузере, где открыт ваш сеанс, и \
                 пытался открыть хранилище неверным passkey. Оно осталось закрытым.",
            ),
            (MailLanguage::Ru, Self::BackupCodeUsed) => (
                "Использован резервный код",
                "Кто-то ввёл ваш мастер-пароль и один из ваших резервных кодов. Этот код больше \
                 не действует.",
            ),
            (MailLanguage::Ru, Self::ConnectionCodeUsed) => (
                "Использован код подключения",
                "Кто-то ввёл ваш мастер-пароль и код из вашего веб-хранилища, например чтобы \
                 подключить расширение браузера. Открыт новый сеанс.",
            ),
            (MailLanguage::Ru, Self::CompanySignInMissing) => (
                "Ваш мастер-пароль без аккаунта компании",
                "Кто-то правильно ввёл ваш мастер-пароль, но не вошёл сначала через аккаунт \
                 компании. Так бывает и тогда, когда вы сами забыли этот шаг.",
            ),
        }
    }

    const fn advice(self, language: MailLanguage) -> &'static str {
        match (language, self) {
            (_, Self::Test) => "",
            (MailLanguage::En, Self::CertificateExpires | Self::CertificateExpired) => {
                "Certificates of your own have to be replaced on the server. If Cyphrnex gets them \
                 itself, its log says why that failed."
            }
            (MailLanguage::Ru, Self::CertificateExpires | Self::CertificateExpired) => {
                "Собственный сертификат нужно заменить на сервере. Если Cyphrnex получает \
                 сертификаты сам, причина сбоя есть в его журнале."
            }
            (MailLanguage::En, Self::Invitation) => {
                "Nobody will ever ask you for your master password by email."
            }
            (MailLanguage::Ru, Self::Invitation) => {
                "Никто и никогда не спросит ваш мастер-пароль в письме."
            }
            (MailLanguage::En, Self::WrongPasskey) => {
                "If this was not you, change the password of your company account, end sessions \
                 you do not know in the settings, and tell an administrator. Open the vault as \
                 usual, this message contains no link on purpose."
            }
            (MailLanguage::Ru, Self::WrongPasskey) => {
                "Если это были не вы, смените пароль аккаунта компании, завершите незнакомые \
                 сеансы в настройках и сообщите администратору. Откройте хранилище как обычно: \
                 ссылки в этом письме нет намеренно."
            }
            (
                MailLanguage::En,
                Self::WrongSecondFactor
                | Self::BackupCodeUsed
                | Self::ConnectionCodeUsed
                | Self::CompanySignInMissing,
            ) => {
                "If this was not you, change your master password now and tell an administrator. \
                 Open the vault as usual, this message contains no link on purpose."
            }
            (
                MailLanguage::Ru,
                Self::WrongSecondFactor
                | Self::BackupCodeUsed
                | Self::ConnectionCodeUsed
                | Self::CompanySignInMissing,
            ) => {
                "Если это были не вы, сейчас же смените мастер-пароль и сообщите администратору. \
                 Откройте хранилище как обычно: ссылки в этом письме нет намеренно."
            }
            (MailLanguage::En, Self::AccessRecoveryRequested | Self::AccessRecoveryOpened) => {
                "The settings of the organization show who asked, who approved and why. If you have \
                 doubts, talk to an owner. This message contains no link on purpose."
            }
            (MailLanguage::Ru, Self::AccessRecoveryRequested | Self::AccessRecoveryOpened) => {
                "В настройках организации видно, кто запросил доступ, кто одобрил и почему. Если \
                 есть сомнения, поговорите с владельцем. Ссылки в этом письме нет намеренно."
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

/// More than any token needs.
const MAX_ANSWER_LEN: usize = 64 * 1024;

#[derive(Deserialize)]
struct Token {
    access_token: Secret,
}

/// Why there is no token. The description next to it can contain names.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Refusal {
    error: String,
    /// Numbers of Microsoft, which its documentation explains.
    error_codes: Vec<u64>,
}

/// Gets a token for the application, valid for about an hour. Nothing keeps it for longer
/// than one round of messages.
async fn token(
    client: &reqwest::Client,
    application: &MailApplication,
    secret: &str,
) -> Result<Secret, ApiError> {
    let unavailable = |_| {
        tracing::warn!("the provider of the application for email did not answer");
        ApiError::MailApplicationRefused
    };
    if !is_secure(&application.token_address) {
        return Err(ApiError::BadRequest);
    }
    let mut answer = client
        .post(&application.token_address)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", &application.client_id),
            ("client_secret", secret),
            ("scope", &application.scope),
        ])
        .send()
        .await
        .map_err(unavailable)?;
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_ANSWER_LEN));
    while let Some(chunk) = answer.chunk().await.map_err(unavailable)? {
        if body.len() + chunk.len() > MAX_ANSWER_LEN {
            return Err(ApiError::MailApplicationRefused);
        }
        body.extend_from_slice(&chunk);
    }
    if answer.status().is_success()
        && let Ok(token) = serde_json::from_slice::<Token>(&body)
        // It becomes part of a line for the mail server.
        && token.access_token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Ok(token.access_token);
    }
    let refusal: Refusal = serde_json::from_slice(&body).unwrap_or_default();
    let reason: String = refusal
        .error
        .chars()
        .filter(|c| c.is_ascii_lowercase() || *c == '_')
        .take(40)
        .collect();
    tracing::warn!(
        status = answer.status().as_u16(),
        %reason,
        codes = ?refusal.error_codes,
        "the provider gave no token to the application for email"
    );
    Err(ApiError::MailApplicationRefused)
}

/// How to reach the mail server.
struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    sender: Mailbox,
    language: MailLanguage,
}

/// The mail server did not accept a message. Without details, which can contain addresses.
struct NotSent;

impl Mailer {
    async fn new(
        state: &AppState,
        settings: &MailSettings,
        password: Option<&str>,
    ) -> Result<Self, ApiError> {
        let origin = &*state.origin;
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
        if let (Some(application), Some(secret)) = (&settings.application, password) {
            let token = token(state.company.client(), application, secret).await?;
            // Only this way: the others would send the token as a password.
            transport = transport
                .authentication(vec![Mechanism::Xoauth2])
                .credentials(Credentials::new(
                    settings.username.clone(),
                    token.to_string(),
                ));
        } else if let Some(password) = password {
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
        Self::new(state, &settings, password).await.map(Some)
    }

    async fn send(&self, to: &str, text: Text, middle: &str) -> Result<(), NotSent> {
        let (subject, first) = text.words(self.language);
        let paragraphs = [first, middle, text.advice(self.language)];
        let body = paragraphs
            .into_iter()
            .filter(|paragraph| !paragraph.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n");
        let message = Message::builder()
            .from(self.sender.clone())
            .to(to.parse().map_err(|_| NotSent)?)
            .subject(format!("Cyphrnex: {subject}"))
            // Out of office replies would go to whoever reads the sender's mailbox.
            .raw_header(lettre::message::header::HeaderValue::new(
                lettre::message::header::HeaderName::new_from_ascii_str("Auto-Submitted"),
                "auto-generated".to_owned(),
            ))
            .body(format!("{body}\n"))
            .map_err(|_| NotSent)?;
        // The library waits for each answer, but not for the whole conversation.
        match tokio::time::timeout(TIMEOUT * 2, self.transport.send(message)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(error)) => {
                // The text of the answer can contain addresses, its number cannot.
                let code = error.status().map(|code| code.to_string());
                tracing::warn!(code, "the mail server did not accept a message");
                Err(NotSent)
            }
            Err(_) => Err(NotSent),
        }
    }

    /// Whether the mail server lets us in. Then a failure is about one message only.
    async fn is_reachable(&self) -> bool {
        let answer = tokio::time::timeout(TIMEOUT * 2, self.transport.test_connection()).await;
        matches!(answer, Ok(Ok(true)))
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
        application: match row.try_get::<Option<String>, _>("token_address")? {
            Some(token_address) => Some(MailApplication {
                token_address,
                client_id: row.try_get("client_id")?,
                scope: row.try_get("scope")?,
            }),
            None => None,
        },
    })
}

/// Everything that decides who receives the stored password.
fn target(settings: &MailSettings) -> (&str, u16, &str, Option<[&str; 3]>) {
    let application = settings.application.as_ref();
    (
        &settings.host,
        settings.port,
        &settings.username,
        application.map(|one| [&*one.token_address, &one.client_id, &one.scope]),
    )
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
        && (3..=320).contains(&settings.sender.len())
        && settings.application.as_ref().is_none_or(|application| {
            !settings.username.is_empty()
                && is_secure(&application.token_address)
                && application.token_address.len() <= 500
                && (1..=200).contains(&application.client_id.len())
                && (1..=500).contains(&application.scope.len())
        });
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
        // A stored password is never sent to another server than the one it was meant for, nor
        // the secret of an application to another provider.
        let row = stored.ok_or(ApiError::BadRequest)?;
        let known = settings_from(&row)?;
        if target(&known) != target(&settings) {
            return Err(ApiError::BadRequest);
        }
        Some(
            row.try_get::<Option<Vec<u8>>, _>("password")?
                .ok_or(ApiError::BadRequest)?,
        )
    };
    let password = open(&state.secret, sealed.clone())?;
    let password = password.as_ref().map(|password| password.as_str());
    let mailer = Mailer::new(&state, &settings, password).await?;
    let own: String = sqlx::query_scalar("SELECT email FROM accounts WHERE id = $1")
        .bind(administrator.id())
        .fetch_one(&state.pool)
        .await?;
    mailer
        .send(&own, Text::Test, "")
        .await
        .map_err(|_| ApiError::MailUnavailable)?;

    let application = settings.application.as_ref();
    let mut transaction = state.pool.begin().await?;
    // Nobody wants notices about what happened before.
    sqlx::query(
        "INSERT INTO mail_settings
            (host, port, starts_plain, username, password, sender, language, token_address,
             client_id, scope, last_event)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, (SELECT coalesce(max(id), 0) FROM events))
         ON CONFLICT (single) DO UPDATE SET host = excluded.host, port = excluded.port,
            starts_plain = excluded.starts_plain, username = excluded.username,
            password = excluded.password, sender = excluded.sender, language = excluded.language,
            token_address = excluded.token_address, client_id = excluded.client_id,
            scope = excluded.scope,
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
    .bind(application.map(|one| &one.token_address))
    .bind(application.map(|one| &one.client_id))
    .bind(application.map(|one| &one.scope))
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
    sqlx::query("DELETE FROM mail_notices")
        .execute(&mut *transaction)
        .await?;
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
        Err(error) => {
            note(&state.pool, true).await;
            tracing::error!(code = error.code(), "the settings for email are not usable");
            return false;
        }
    };
    // The code is not part of the address, where it would end up in logs and histories.
    let middle = format!("{}\n\n{code}", state.origin);
    let result = mailer.send(email, Text::Invitation, &middle).await;
    if result.is_err() {
        tracing::warn!("an invitation could not be sent");
    }
    note(&state.pool, result.is_err()).await;
    result.is_ok()
}

/// Finds out which new events people have to hear about.
async fn collect_notices(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    let last: Option<i64> = sqlx::query_scalar("SELECT last_event FROM mail_settings FOR UPDATE")
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(last) = last else { return Ok(()) };
    // Numbers are given out before a transaction ends, so the newest events have to wait
    // until no earlier one can appear any more.
    let newest: Option<i64> = sqlx::query_scalar(
        "SELECT coalesce(min(id) FILTER (WHERE at >= now() - interval '10 seconds') - 1, max(id))
         FROM events WHERE id > $1",
    )
    .bind(last)
    .fetch_one(&mut *transaction)
    .await?;
    let Some(newest) = newest.filter(|newest| *newest > last) else {
        return Ok(());
    };
    let events: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM events
         WHERE id > $1 AND id <= $2 AND at > now() - interval '1 day'
           AND kind IN ('passwordChanged', 'recoveryCodeRenewed', 'accountRecovered',
            'factorsChanged', 'factorsReset', 'wrongSecondFactor', 'wrongPasskey',
            'backupCodeUsed', 'connectionCodeUsed', 'companySignInMissing', 'accessRecoveryRequested',
            'accessRecoveryOpened')
         ORDER BY id",
    )
    .bind(last)
    .bind(newest)
    .fetch_all(&mut *transaction)
    .await?;
    for event in events {
        // Some things can happen many times. One message an hour is enough, counted from
        // when it was really sent, or one that still waits.
        sqlx::query(
            "INSERT INTO mail_notices (event_id, account_id, kind, at)
             SELECT e.id, a.id, e.kind, e.at FROM events e
             JOIN accounts a ON NOT a.disabled
                AND a.id = CASE WHEN e.kind IN ('factorsReset', 'accessRecoveryRequested',
                    'accessRecoveryOpened') THEN e.subject_id ELSE e.actor_id END
             WHERE e.id = $1
               AND NOT (e.kind IN ('wrongSecondFactor', 'wrongPasskey', 'companySignInMissing')
                AND EXISTS (SELECT 1 FROM mail_notices n
                    WHERE n.account_id = a.id AND n.kind = e.kind
                      AND CASE WHEN n.sent_at IS NULL THEN n.at > now() - interval '1 day'
                        ELSE n.sent_at > e.at - interval '1 hour' END))
               AND (SELECT count(*) FROM mail_notices n
                WHERE n.account_id = a.id AND n.at > e.at - interval '1 hour') < $2
             ON CONFLICT DO NOTHING",
        )
        .bind(event)
        .bind(MAX_HOURLY)
        .execute(&mut *transaction)
        .await?;
    }
    sqlx::query("UPDATE mail_settings SET last_event = $1")
        .bind(newest)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("DELETE FROM mail_notices WHERE at < now() - interval '2 days'")
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await
}

/// Sends the notices that are due. Each is tried for a day: if the mail server is away, all
/// of them wait, and if it only refuses one, the others go on.
pub async fn send_notices(state: &AppState) -> Result<(), sqlx::Error> {
    collect_notices(&state.pool).await?;
    let rows = sqlx::query(
        "SELECT n.event_id, n.kind, a.email,
            to_char(n.at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS at
         FROM mail_notices n JOIN accounts a ON a.id = n.account_id
         WHERE n.sent_at IS NULL AND n.next_attempt <= now()
           AND n.at > now() - interval '1 day' AND NOT a.disabled
         ORDER BY n.next_attempt, n.event_id LIMIT $1",
    )
    .bind(BATCH)
    .fetch_all(&state.pool)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let mailer = match Mailer::load(state).await {
        Ok(Some(mailer)) => mailer,
        Ok(None) => return Ok(()),
        Err(error) => {
            // Without a token, they wait like without a mail server.
            note(&state.pool, true).await;
            tracing::error!(code = error.code(), "the settings for email are not usable");
            return Ok(());
        }
    };
    for row in &rows {
        let Some(text) = Text::of(row.try_get("kind")?) else {
            continue;
        };
        let email: String = row.try_get("email")?;
        let time: String = row.try_get("at")?;
        let result = mailer.send(&email, text, &format!("{time} UTC")).await;
        note(&state.pool, result.is_err()).await;
        // Stored after each message, so that none is sent twice after an interruption.
        let query = if result.is_ok() {
            "UPDATE mail_notices SET sent_at = now() WHERE event_id = $1"
        } else if mailer.is_reachable().await {
            tracing::warn!("the mail server refused a notice");
            "UPDATE mail_notices SET attempts = attempts + 1,
                next_attempt = now() + make_interval(mins => least(power(2, attempts), 60)::integer)
             WHERE event_id = $1"
        } else {
            tracing::warn!("the mail server does not let us in, notices wait");
            return Ok(());
        };
        sqlx::query(query)
            .bind(row.try_get::<i64, _>("event_id")?)
            .execute(&state.pool)
            .await?;
    }
    Ok(())
}

/// Tells every administrator once per certificate and urgency. Whoever could not be reached
/// is tried again the next time.
pub async fn warn_about_certificate(
    state: &AppState,
    expires_at: i64,
    urgency: i16,
) -> Result<(), sqlx::Error> {
    let rows = sqlx::query(
        "SELECT a.id, a.email,
            to_char(to_timestamp($1) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS at
         FROM accounts a
         WHERE a.administrator AND NOT a.disabled AND NOT EXISTS (
            SELECT 1 FROM certificate_notices n
            WHERE n.account_id = a.id AND n.expires_at = to_timestamp($1) AND n.urgency >= $2)
         ORDER BY a.id",
    )
    .bind(expires_at)
    .bind(urgency)
    .fetch_all(&state.pool)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let mailer = match Mailer::load(state).await {
        Ok(Some(mailer)) => mailer,
        Ok(None) => return Ok(()),
        Err(error) => {
            // Without a token, they wait like without a mail server.
            note(&state.pool, true).await;
            tracing::error!(code = error.code(), "the settings for email are not usable");
            return Ok(());
        }
    };
    let text = if urgency >= 3 {
        Text::CertificateExpired
    } else {
        Text::CertificateExpires
    };
    let host = state
        .origin
        .split_once("://")
        .map_or(&*state.origin, |(_, host)| host);
    for row in &rows {
        let email: String = row.try_get("email")?;
        let time: String = row.try_get("at")?;
        let result = mailer
            .send(&email, text, &format!("{host}: {time} UTC"))
            .await;
        note(&state.pool, result.is_err()).await;
        if result.is_err() {
            tracing::warn!("a warning about the certificate could not be sent");
            continue;
        }
        sqlx::query(
            "INSERT INTO certificate_notices (account_id, expires_at, urgency)
             VALUES ($1, to_timestamp($2), $3) ON CONFLICT DO NOTHING",
        )
        .bind(row.try_get::<Uuid, _>("id")?)
        .bind(expires_at)
        .bind(urgency)
        .execute(&state.pool)
        .await?;
    }
    sqlx::query("DELETE FROM certificate_notices WHERE expires_at < now() - interval '1 year'")
        .execute(&state.pool)
        .await?;
    Ok(())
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

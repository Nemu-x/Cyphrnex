use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use cyphrnex_protocol::{ErrorBody, password::PasswordError};

/// Everything a request can fail with. Clients only see a stable code.
#[derive(Debug)]
pub(crate) enum ApiError {
    BadRequest,
    /// Wrong password or recovery code, or an unknown account: never which one.
    InvalidCredentials,
    AttemptExpired,
    /// Wrong code or passkey.
    WrongCode,
    /// The server has no domain name.
    PasskeysUnavailable,
    Unauthenticated,
    RegistrationClosed,
    ForeignOrigin,
    /// Also used for things that exist but belong to someone else.
    NotFound,
    EmailTaken,
    /// Only revealed to someone who knows the password.
    AccountDisabled,
    /// The master password must be confirmed again first.
    ConfirmationRequired,
    /// The account must have a second factor.
    SecondFactorRequired,
    /// The rules need a sign-in at the company as well.
    CompanySignInRequired,
    /// An identity provider does not answer as it should.
    ProviderUnavailable,
    /// There is no connection to the directory.
    DirectoryUnreachable,
    /// The certificate of the directory is not trusted.
    DirectoryCertificate,
    /// The directory refuses the account for searching.
    DirectoryAccountRefused,
    /// Nobody matches the place and the filter for people.
    DirectoryFindsNobody,
    /// The mail server did not accept a test message.
    MailUnavailable,
    /// The provider of the application for sending email did not give a token.
    MailApplicationRefused,
    /// The thing is visible, but the rights do not suffice.
    Forbidden,
    /// Nobody could manage the organization any more.
    LastOwner,
    /// Nobody could share the collection any more.
    LastManager,
    /// The group follows a directory, which says otherwise.
    GroupLinked,
    /// The group in the directory has no members that can be seen.
    EmptyGroup,
    /// The directory has no such group.
    NoSuchGroup,
    /// Nobody could manage the server any more.
    LastAdministrator,
    /// Records or collections would be lost.
    NotEmpty,
    /// Nobody could ever open the workspace of the person again.
    WorkspaceNotRecoverable,
    /// A rule prohibits personal vaults.
    PersonalVaultDisabled,
    /// The certificate is not PEM.
    CertificateUnreadable,
    /// Its key is missing, encrypted, too short or of a kind that browsers do not support.
    CertificateKeyUnusable,
    CertificateOtherKey,
    CertificateOtherName,
    CertificateExpired,
    /// The certificates do not lead to each other.
    CertificateChainBroken,
    CertificateWrongPurpose,
    /// Nginx did not accept it, so the previous one is in use.
    CertificateRefused,
    Conflict,
    /// Larger than the rules allow.
    FileTooLarge,
    /// The files of a collection have no more space.
    StorageFull,
    TooManyAttempts,
    Internal,
}

impl ApiError {
    /// The same that clients get. For the log, because it never contains anything else.
    pub(crate) const fn code(&self) -> &'static str {
        self.parts().1
    }

    const fn parts(&self) -> (StatusCode, &'static str) {
        match self {
            Self::BadRequest => (StatusCode::BAD_REQUEST, "badRequest"),
            Self::InvalidCredentials => (StatusCode::FORBIDDEN, "invalidCredentials"),
            Self::PasskeysUnavailable => (StatusCode::CONFLICT, "passkeysUnavailable"),
            Self::WrongCode => (StatusCode::FORBIDDEN, "wrongCode"),
            Self::AttemptExpired => (StatusCode::GONE, "attemptExpired"),
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            Self::RegistrationClosed => (StatusCode::FORBIDDEN, "registrationClosed"),
            Self::ForeignOrigin => (StatusCode::FORBIDDEN, "foreignOrigin"),
            Self::NotFound => (StatusCode::NOT_FOUND, "notFound"),
            Self::EmailTaken => (StatusCode::CONFLICT, "emailTaken"),
            Self::AccountDisabled => (StatusCode::FORBIDDEN, "accountDisabled"),
            Self::ConfirmationRequired => (StatusCode::FORBIDDEN, "confirmationRequired"),
            Self::SecondFactorRequired => (StatusCode::FORBIDDEN, "secondFactorRequired"),
            Self::CompanySignInRequired => (StatusCode::FORBIDDEN, "companySignInRequired"),
            Self::ProviderUnavailable => (StatusCode::BAD_GATEWAY, "providerUnavailable"),
            Self::DirectoryUnreachable => (StatusCode::BAD_GATEWAY, "directoryUnreachable"),
            Self::DirectoryCertificate => (StatusCode::BAD_GATEWAY, "directoryCertificate"),
            Self::DirectoryAccountRefused => (StatusCode::BAD_GATEWAY, "directoryAccountRefused"),
            Self::DirectoryFindsNobody => (StatusCode::BAD_GATEWAY, "directoryFindsNobody"),
            Self::MailUnavailable => (StatusCode::BAD_GATEWAY, "mailUnavailable"),
            Self::MailApplicationRefused => (StatusCode::BAD_GATEWAY, "mailApplicationRefused"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::LastOwner => (StatusCode::CONFLICT, "lastOwner"),
            Self::LastManager => (StatusCode::CONFLICT, "lastManager"),
            Self::GroupLinked => (StatusCode::CONFLICT, "groupLinked"),
            Self::EmptyGroup => (StatusCode::CONFLICT, "emptyGroup"),
            Self::NoSuchGroup => (StatusCode::NOT_FOUND, "noSuchGroup"),
            Self::FileTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "fileTooLarge"),
            Self::StorageFull => (StatusCode::CONFLICT, "storageFull"),
            Self::WorkspaceNotRecoverable => (StatusCode::CONFLICT, "workspaceNotRecoverable"),
            Self::PersonalVaultDisabled => (StatusCode::FORBIDDEN, "personalVaultDisabled"),
            Self::NotEmpty => (StatusCode::CONFLICT, "notEmpty"),
            Self::LastAdministrator => (StatusCode::CONFLICT, "lastAdministrator"),
            Self::CertificateUnreadable => (StatusCode::BAD_REQUEST, "certificateUnreadable"),
            Self::CertificateKeyUnusable => (StatusCode::BAD_REQUEST, "certificateKeyUnusable"),
            Self::CertificateOtherKey => (StatusCode::BAD_REQUEST, "certificateOtherKey"),
            Self::CertificateOtherName => (StatusCode::BAD_REQUEST, "certificateOtherName"),
            Self::CertificateExpired => (StatusCode::BAD_REQUEST, "certificateExpired"),
            Self::CertificateChainBroken => (StatusCode::BAD_REQUEST, "certificateChainBroken"),
            Self::CertificateWrongPurpose => (StatusCode::BAD_REQUEST, "certificateWrongPurpose"),
            Self::CertificateRefused => (StatusCode::CONFLICT, "certificateRefused"),
            Self::Conflict => (StatusCode::CONFLICT, "conflict"),
            Self::TooManyAttempts => (StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = self.parts();
        let error = code.to_owned();
        (status, Json(ErrorBody { error })).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        // Database errors can quote values, so only their kind is logged.
        let code = error
            .as_database_error()
            .and_then(|error| error.code())
            .map(std::borrow::Cow::into_owned);
        tracing::error!(?code, "database request failed");
        Self::Internal
    }
}

impl From<PasswordError> for ApiError {
    fn from(error: PasswordError) -> Self {
        match error {
            PasswordError::Invalid => Self::BadRequest,
            PasswordError::Rejected => Self::InvalidCredentials,
        }
    }
}

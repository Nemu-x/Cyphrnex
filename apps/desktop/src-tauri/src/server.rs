//! The only connection of the application. The window has no access to the network: it hands
//! over requests, which go to the interface of the chosen server and nowhere else.

use std::time::Duration;

use reqwest::{Client, ClientBuilder, Method, redirect};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use url::Url;

use crate::settings::is_local;

/// More than any vault needs, less than what would fill the memory.
const MAX_ANSWER: usize = 256 * 1024 * 1024;
/// A connection without any data for this long counts as lost.
const SILENCE: Duration = Duration::from_secs(60);
const API: &str = "/api/";
/// Tells whether something needs to be set up. Every server answers it to everybody.
const SETUP: &str = "/api/setup";
/// Carries a replaced token, see the server.
const TOKEN_HEADER: &str = "x-cyphrnex-token";

/// A request of the window. Headers cannot be chosen freely.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Request {
    /// The origin that the window means.
    server: String,
    method: String,
    path: String,
    body: Option<String>,
    token: Option<SecretString>,
    account: Option<String>,
}

/// The answer of the server. Errors of the server are answers too.
#[derive(Debug, Serialize)]
pub(crate) struct Answer {
    status: u16,
    body: String,
    token: Option<String>,
}

/// Why there is no answer. The names are known to the window.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Failure {
    /// The window asked for something that it may not.
    Refused,
    /// The certificate of the server is not trusted.
    Certificate,
    /// No connection, or no usable answer.
    Network,
}

impl Request {
    pub(crate) fn is_for(&self, server: &Url) -> bool {
        self.server == server.origin().ascii_serialization()
    }
}

pub(crate) struct Clients {
    remote: Client,
    /// Without the proxy of the system: what is sent without encryption stays here.
    local: Client,
}

impl Clients {
    pub(crate) fn new() -> reqwest::Result<Self> {
        Ok(Self {
            remote: builder().build()?,
            local: builder().no_proxy().build()?,
        })
    }

    fn for_server(&self, server: &Url) -> &Client {
        if is_local(server) {
            &self.local
        } else {
            &self.remote
        }
    }
}

fn builder() -> ClientBuilder {
    Client::builder()
        .user_agent(agent())
        // Redirects could lead requests with a token to somebody else.
        .redirect(redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
}

/// How long to wait for the first byte of an answer. Files need time on slow connections,
/// here one minute for every 1.5 MB.
fn patience(length: usize) -> Duration {
    SILENCE + Duration::from_secs((length / 25_000) as u64)
}

/// Names the system like browsers do, so that people recognize their session.
fn agent() -> &'static str {
    if cfg!(target_os = "windows") {
        concat!("Cyphrnex/", env!("CARGO_PKG_VERSION"), " (Windows)")
    } else if cfg!(target_os = "macos") {
        concat!("Cyphrnex/", env!("CARGO_PKG_VERSION"), " (Mac OS X)")
    } else {
        concat!("Cyphrnex/", env!("CARGO_PKG_VERSION"), " (Linux)")
    }
}

/// The address of a path, if it stays within the interface of the server.
fn target(server: &Url, path: &str) -> Option<Url> {
    // Parsing removes parts such as `..`, so the result has to be checked, not the text.
    let url = server.join(path).ok()?;
    let stays = url.origin() == server.origin() && url.path().starts_with(API);
    (path.starts_with(API) && stays && url.fragment().is_none()).then_some(url)
}

pub(crate) async fn send(
    clients: &Clients,
    server: &Url,
    request: Request,
) -> Result<Answer, Failure> {
    let method = match request.method.as_str() {
        "GET" => Method::GET,
        "POST" => Method::POST,
        "PUT" => Method::PUT,
        "DELETE" => Method::DELETE,
        _ => return Err(Failure::Refused),
    };
    let url = target(server, &request.path).ok_or(Failure::Refused)?;
    let mut built = clients
        .for_server(server)
        .request(method, url)
        .header("x-cyphrnex-client", "desktop");
    if let Some(token) = &request.token {
        // Marked as sensitive, so that it never appears in a message.
        built = built.bearer_auth(token.expose_secret());
    }
    if let Some(account) = request.account {
        built = built.header("x-cyphrnex-account", account);
    }
    let patience = patience(request.body.as_ref().map_or(0, |body| body.len()));
    if let Some(body) = request.body {
        built = built.header("content-type", "application/json").body(body);
    }
    let mut response = within(patience, built.send()).await?;
    let status = response.status().as_u16();
    let token = response
        .headers()
        .get(TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut body = Vec::new();
    while let Some(part) = within(SILENCE, response.chunk()).await? {
        if body.len() + part.len() > MAX_ANSWER {
            return Err(Failure::Network);
        }
        body.extend_from_slice(&part);
    }
    let body = String::from_utf8(body).map_err(|_| Failure::Network)?;
    Ok(Answer {
        status,
        body,
        token,
    })
}

/// Whether a Cyphrnex server answers at an address.
pub(crate) async fn answers(clients: &Clients, server: &Url) -> Result<(), Failure> {
    let request = Request {
        server: server.origin().ascii_serialization(),
        method: "GET".into(),
        path: SETUP.into(),
        body: None,
        token: None,
        account: None,
    };
    // Other websites answer every address with their first page.
    let answer = send(clients, server, request).await?;
    let setup: Option<serde_json::Value> = serde_json::from_str(&answer.body).ok();
    if answer.status == 200 && setup.is_some_and(|setup| setup["minPasswordLength"].is_u64()) {
        Ok(())
    } else {
        Err(Failure::Network)
    }
}

async fn within<T>(
    limit: Duration,
    step: impl Future<Output = reqwest::Result<T>>,
) -> Result<T, Failure> {
    match timeout(limit, step).await {
        Ok(result) => result.map_err(|error| reason(&error)),
        Err(_) => Err(Failure::Network),
    }
}

fn reason(error: &reqwest::Error) -> Failure {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = cause {
        if let Some(rustls::Error::InvalidCertificate(_)) = current.downcast_ref() {
            return Failure::Certificate;
        }
        // The connection wraps the reason in an error of the system, which hides it as source.
        let wrapped = current
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref);
        if let Some(rustls::Error::InvalidCertificate(_)) =
            wrapped.and_then(|inner| inner.downcast_ref())
        {
            return Failure::Certificate;
        }
        cause = current.source();
    }
    Failure::Network
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };

    use super::*;

    fn request(method: &str, path: &str) -> Request {
        Request {
            server: "http://127.0.0.1:1".into(),
            method: method.into(),
            path: path.into(),
            body: Some("{}".into()),
            token: Some("synthetic-token".to_owned().into()),
            account: Some("account".into()),
        }
    }

    /// Answers one connection and returns what it received.
    async fn server(answer: &'static str) -> (Url, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = tokio::spawn(async move {
            let (mut connection, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0; 4096];
            let length = connection.read(&mut buffer).await.unwrap();
            connection.write_all(answer.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&buffer[..length]).into_owned()
        });
        (format!("http://{address}/").parse().unwrap(), received)
    }

    #[test]
    fn requests_stay_within_the_interface_of_the_server() {
        let server: Url = "https://vault.example.com/".parse().unwrap();
        for path in ["/api/vault", "/api/collections/1/records/2?revision=3"] {
            let url = target(&server, path).unwrap();
            assert_eq!(url.as_str(), format!("https://vault.example.com{path}"));
        }
        for path in [
            "https://evil.example/api/vault",
            "//evil.example/api/vault",
            "/\\evil.example/api/vault",
            "/api/../admin",
            "/api/%2e%2e/admin",
            "/api/..\\admin",
            "/other",
            "api/vault",
            "/api/vault#fragment",
            "",
        ] {
            assert_eq!(target(&server, path), None, "{path}");
        }
    }

    #[tokio::test]
    async fn sends_only_known_headers_and_returns_the_new_token() {
        let (url, received) =
            server("HTTP/1.1 200 OK\r\nx-cyphrnex-token: next\r\ncontent-length: 2\r\n\r\n[]")
                .await;
        let answer = send(
            &Clients::new().unwrap(),
            &url,
            request("POST", "/api/vault"),
        )
        .await
        .unwrap();
        assert_eq!((answer.status, answer.body.as_str()), (200, "[]"));
        assert_eq!(answer.token.as_deref(), Some("next"));
        let received = received.await.unwrap().to_lowercase();
        assert!(received.starts_with("post /api/vault http/1.1"));
        for header in [
            "authorization: bearer synthetic-token",
            "x-cyphrnex-account: account",
            "x-cyphrnex-client: desktop",
            "content-type: application/json",
        ] {
            assert!(received.contains(header), "{header}");
        }
        assert!(!received.contains("cookie") && !received.contains("origin:"));
    }

    #[test]
    fn requests_for_another_server_are_recognized() {
        let request = request("GET", "/api/vault");
        assert!(request.is_for(&"http://127.0.0.1:1/".parse().unwrap()));
        for other in ["http://127.0.0.1:2/", "https://127.0.0.1:1/"] {
            assert!(!request.is_for(&other.parse().unwrap()), "{other}");
        }
    }

    #[tokio::test]
    async fn a_proxy_never_sees_requests_to_this_computer() {
        let (proxy, _) = server("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nproxy").await;
        let (url, _) = server("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nlocal").await;
        let proxied = || builder().proxy(reqwest::Proxy::all(proxy.as_str()).unwrap());
        let clients = Clients {
            remote: proxied().build().unwrap(),
            local: proxied().no_proxy().build().unwrap(),
        };
        let answer = send(&clients, &url, request("GET", "/api/vault")).await;
        assert_eq!(answer.unwrap().body, "local");
        let other: Url = "http://vault.example.test/".parse().unwrap();
        let answer = send(&clients, &other, request("GET", "/api/vault")).await;
        assert_eq!(answer.unwrap().body, "proxy");
    }

    #[tokio::test]
    async fn other_websites_are_not_taken_for_a_server() {
        for (answer, expected) in [
            (
                "HTTP/1.1 200 OK\r\ncontent-length: 25\r\n\r\n{\"minPasswordLength\": 12}",
                Ok(()),
            ),
            (
                "HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\n<html>",
                Err(Failure::Network),
            ),
        ] {
            let (url, _) = server(answer).await;
            assert_eq!(answers(&Clients::new().unwrap(), &url).await, expected);
        }
    }

    #[tokio::test]
    async fn follows_no_redirect() {
        let (url, _) = server(
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/api/x\r\ncontent-length: 0\r\n\r\n",
        )
        .await;
        let answer = send(&Clients::new().unwrap(), &url, request("GET", "/api/vault"))
            .await
            .unwrap();
        assert_eq!(answer.status, 302);
    }

    #[test]
    fn large_files_get_more_time() {
        assert_eq!(patience(0), SILENCE);
        // The largest file, encoded, at 2 Mbit/s.
        assert!(patience(35_000_000) > Duration::from_secs(35 * 8 / 2));
    }

    #[tokio::test]
    async fn refuses_other_methods_and_reports_a_missing_server() {
        let url: Url = "http://127.0.0.1:1/".parse().unwrap();
        for (method, expected) in [("CONNECT", Failure::Refused), ("GET", Failure::Network)] {
            let result = send(
                &Clients::new().unwrap(),
                &url,
                request(method, "/api/vault"),
            )
            .await;
            assert_eq!(result.unwrap_err(), expected, "{method}");
        }
    }
}

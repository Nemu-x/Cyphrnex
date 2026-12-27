//! Server entry point.

use std::{error::Error, process::ExitCode, time::Duration};

use cyphrnex_server::{
    AppState, Config, MIGRATOR, certificate, grant_administrator, mail, maintenance,
    manual_certificate, reset_second_factor_of, router,
};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Logging may not be configured yet when startup fails.
            #[allow(clippy::print_stderr)]
            {
                eprintln!("error: {error}");
            }
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let config = Config::from_env()?;
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_new(&config.log)?)
        // The standard output of commands is for their result.
        .with_writer(std::io::stderr)
        .init();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments
        .first()
        .is_some_and(|command| command == "certificate")
    {
        return renew_certificate(arguments.get(1).map(String::as_str)).await;
    }

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(30))
        .connect_with(config.database.clone())
        .await?;

    match arguments.as_slice() {
        [] => {}
        [command, email] if command == "grant-admin" => {
            MIGRATOR.run(&pool).await?;
            return if grant_administrator(&pool, email).await? {
                tracing::warn!("the account is an administrator now");
                Ok(())
            } else {
                Err("there is no account with this email address".into())
            };
        }
        [command, email] if command == "reset-second-factor" => {
            MIGRATOR.run(&pool).await?;
            return if reset_second_factor_of(&pool, email).await? {
                tracing::warn!("the account has no second factor any more");
                Ok(())
            } else {
                Err("there is no account with this email address".into())
            };
        }
        _ => {
            return Err(
                "usage: cyphrnex-server [grant-admin <email> | reset-second-factor <email> | certificate [--force | --temporary]]".into(),
            );
        }
    }

    let state = AppState::new(&config, pool.clone()).await?;

    tokio::spawn(maintenance::run(state.clone()));
    tokio::spawn(mail::run(state.clone()));

    let listener = TcpListener::bind(config.bind).await?;
    tracing::info!(address = %listener.local_addr()?, "listening");
    tracing::warn!("experimental build: do not store real secrets");

    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown())
        .await?;
    pool.close().await;
    tracing::info!("stopped");
    Ok(())
}

/// Prints the directory of a new certificate, or nothing if none was due.
async fn renew_certificate(option: Option<&str>) -> Result<(), Box<dyn Error>> {
    let force = match option {
        None | Some("--temporary") => false,
        Some("--force") => true,
        Some(_) => return Err("usage: cyphrnex-server certificate [--force | --temporary]".into()),
    };
    let candidate = if option == Some("--temporary") {
        manual_certificate::temporary(&Config::from_env()?.origin)?
    } else {
        certificate::renew(&certificate::Settings::from_env()?, force).await?
    };
    if let Some(candidate) = candidate {
        #[allow(clippy::print_stdout)]
        {
            println!("{}", candidate.display());
        }
    }
    Ok(())
}

/// Resolves on Ctrl+C, or on SIGTERM as sent by container runtimes.
async fn shutdown() {
    let interrupt = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "cannot listen for Ctrl+C");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}

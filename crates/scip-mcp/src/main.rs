//! scip — MCP stdio server binary. Transport wiring only; the
//! logic lives in `scip-core` and the handler in `scip_mcp`'s
//! sibling module `server`.
//!
//! The MCP framing runs on rmcp 3.8 and speaks the modern
//! protocol era only (2026-07-28): sessions open with
//! `server/discover` and every request carries its protocol
//! version in `_meta` — there is no `initialize` handshake.
//! Legacy contact is refused at the stdio front door (see
//! `guard`) with the typed −32022 unsupported-version error.

#![forbid(unsafe_code)]

mod guard;
mod server;

use std::sync::Arc;

use rmcp::ServiceExt;
use rmcp::transport::async_rw::AsyncRwTransport;
use scip_core::IndexerPaths;
use tokio::sync::Mutex;

/// Duplex buffer between the era guard and the SDK service.
/// Request lines can reach the 4 MiB line bound; the SDK consumes
/// incrementally, so this only needs to cover response bursts.
const DUPLEX_BUFFER_BYTES: usize = 1024 * 1024;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let indexer_paths = IndexerPaths::from_env();
    eprintln!(
        "scip {} (indexers: lua={}, go={}, ruby={}, clang={}, java={})",
        env!("CARGO_PKG_VERSION"),
        indexer_paths.lua.display(),
        indexer_paths.go.display(),
        indexer_paths.ruby.display(),
        indexer_paths.clang.display(),
        indexer_paths.java.display(),
    );
    serve(ScipServer::new(indexer_paths)).await?;
    Ok(())
}

use server::ScipServer;

/// Serve MCP until stdin EOF: the guard owns stdio, the SDK
/// service sits behind an in-process duplex, and a pump copies
/// its responses back to stdout through the same lock the guard
/// writes with.
async fn serve(handler: ScipServer) -> std::io::Result<()> {
    let (client_side, server_side) = tokio::io::duplex(DUPLEX_BUFFER_BYTES);
    let (server_read, server_write) = tokio::io::split(server_side);
    let (client_read, client_write) = tokio::io::split(client_side);
    let stdout: guard::SharedStdout = Arc::new(Mutex::new(tokio::io::stdout()));

    let ordering = guard::Ordering::new();
    let serve = tokio::spawn(async move {
        let transport = AsyncRwTransport::new_server(server_read, server_write);
        match handler.serve(transport).await {
            Ok(running) => running
                .waiting()
                .await
                .map(|_| ())
                .map_err(|error| std::io::Error::other(error.to_string())),
            // The client closed the connection before selecting a
            // lifecycle (a probe, a spawn check, a client that only
            // ever wanted the refusal): bare EOF is a clean end of
            // session.
            Err(rmcp::service::ServerInitializeError::ConnectionClosed(_)) => Ok(()),
            Err(error) => Err(std::io::Error::other(error.to_string())),
        }
    });
    let mut pump = tokio::spawn(guard::pump(
        client_read,
        Arc::clone(&stdout),
        Arc::clone(&ordering),
    ));

    // When stdin reaches EOF the guard shuts the duplex write side
    // down, which ends the SDK service; the pump ends when the
    // service's transport drops. The pump wait is bounded as a
    // backstop: a response still in flight when the service ends
    // gets its chance to drain, but a wedged pump cannot hang exit.
    let guard_result = guard::run(tokio::io::stdin(), client_write, stdout, ordering).await;
    let serve_result = match serve.await {
        Ok(result) => result,
        Err(error) => Err(std::io::Error::other(error.to_string())),
    };
    if tokio::time::timeout(std::time::Duration::from_secs(2), &mut pump)
        .await
        .is_err()
    {
        pump.abort();
    }
    guard_result.and(serve_result)
}

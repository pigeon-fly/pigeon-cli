//! The platform's API with the OAuth bearer: MCP `tools/call` on `/mcp` (stateless JSON-RPC).
//! A 401 refreshes the access token once and retries. (Agent B builds this.)

use anyhow::Result;
use serde_json::Value;

/// A signed-in client of one platform host.
pub struct Api {
    /// The platform origin.
    pub host: String,
    // Agent B: access token, client id, secret store handle, HTTP agent.
}

impl Api {
    /// A client for `host`, using the refresh token saved by `pigeon space authorize`.
    /// Fails with a message telling the person to run `pigeon space authorize` when there is
    /// none or it has expired.
    pub fn signed_in(host: &str) -> Result<Self> {
        let _ = host;
        todo!("agent B")
    }

    /// Calls the MCP tool `name` with `args`; returns its `structuredContent`, or its text
    /// parsed as JSON, or its text as a JSON string. A tool error (`isError`) is an `Err` with
    /// the tool's text.
    pub fn call_tool(&mut self, name: &str, args: Value) -> Result<Value> {
        let _ = (name, args);
        todo!("agent B")
    }
}

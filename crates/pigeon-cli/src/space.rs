//! `pigeon space …`: sign in to a platform, list the spaces, choose the default, sign out.

use anyhow::{Context, Result, bail};
use clap::Args;
use serde_json::{Value, json};

use crate::SpaceCommand;
use crate::api::Api;
use crate::auth;
use crate::config::{Config, Platform, Space};
use crate::secrets;

#[derive(Args)]
pub struct AuthorizeArgs {
    /// The platform origin.
    #[arg(long, default_value = crate::config::DEFAULT_HOST)]
    pub host: String,
    /// The space to make the default after signing in.
    #[arg(long)]
    pub space: Option<String>,
    /// Print the sign-in URL instead of opening the browser.
    #[arg(long)]
    pub no_browser: bool,
    /// Register this computer with the platform again, as a new client.
    #[arg(long)]
    pub reregister: bool,
}

#[derive(Args)]
pub struct SignoutArgs {
    /// Also tell the platform to forget this computer's client.
    #[arg(long)]
    pub revoke: bool,
    /// Sign out of this platform only (all of them by default).
    #[arg(long)]
    pub host: Option<String>,
}

pub fn run(command: SpaceCommand) -> Result<()> {
    match command {
        SpaceCommand::Authorize(args) => authorize(&args),
        SpaceCommand::List => list(),
        SpaceCommand::Status => status(),
        SpaceCommand::Use { name } => use_space(&name),
        SpaceCommand::Signout(args) => signout(&args),
    }
}

/// Registers this computer with `host` and saves it, replacing any earlier registration.
fn register(
    config: &mut Config,
    agent: &ureq::Agent,
    meta: &auth::Metadata,
    host: &str,
) -> Result<Platform> {
    let name = auth::client_name();
    print!("  Registering this computer as \"{name}\"… ");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let platform = auth::register(agent, meta, host, &name)?;
    println!("done");
    config.upsert_platform(platform.clone());
    config.save()?;
    Ok(platform)
}

fn authorize(args: &AuthorizeArgs) -> Result<()> {
    let host = auth::normalize_host(&args.host)?;
    let agent = auth::agent(&host);
    let meta = auth::discover(&agent, &host)?;
    println!("  Found authorization server  {host}  (PKCE S256)");

    let mut config = Config::load()?;
    let mut platform = match config.platform(&host) {
        Some(p) if !args.reregister && !p.redirect_uris.is_empty() => {
            println!(
                "  Using this computer's registration ({})",
                p.client_name.as_deref().unwrap_or(&p.client_id)
            );
            p.clone()
        }
        _ => register(&mut config, &agent, &meta, &host)?,
    };
    let (listener, redirect_uri) = match auth::bind_first_free(&platform.redirect_uris) {
        Some(found) => found,
        None => {
            println!("  None of the registered loopback ports is free; registering again.");
            platform = register(&mut config, &agent, &meta, &host)?;
            auth::bind_first_free(&platform.redirect_uris)
                .context("could not listen on any of the registered loopback ports")?
        }
    };

    let pkce = auth::Pkce::new();
    let state = auth::new_state();
    let url = auth::authorize_url(
        &meta.authorization_endpoint,
        &platform.client_id,
        &redirect_uri,
        &pkce.challenge,
        &state,
    );
    if args.no_browser {
        println!("  Open this URL in your browser to sign in with your passkey:");
    } else if auth::open_browser(&url) {
        println!("  Opening your browser to sign in with your passkey…");
        println!("  (If it does not open, visit this URL:)");
    } else {
        println!("  Could not open a browser. Open this URL to sign in with your passkey:");
    }
    println!("  {url}");
    println!(
        "  Waiting for you to allow access in the browser… (if the page says this client is not \
         registered, run again with --reregister)"
    );

    let code = auth::wait_for_callback(listener, &state, auth::CALLBACK_TIMEOUT)?;
    let tokens = auth::exchange_code(
        &agent,
        &meta,
        &platform.client_id,
        &redirect_uri,
        &code,
        &pkce.verifier,
    )
    .context("finishing the sign-in")?;
    let store = secrets::default_store()?;
    store
        .set(&secrets::item::refresh_token(&host), &tokens.refresh_token)
        .context("saving the sign-in")?;

    let mut api = Api::new(platform, agent, meta, tokens.access_token, store);
    let who = api.call_tool("users_whoami", json!({}))?;
    println!("✔ Signed in as {}", acting_name(&who));

    let listed = api
        .call_tool("instances_list", json!({}))
        .map(|v| spaces_of(&v));
    let listed = match listed {
        Ok(l) => l,
        Err(e) => {
            eprintln!("warning: could not list your spaces: {e:#}");
            Vec::new()
        }
    };
    for (name, _) in &listed {
        save_space(&mut config, name, &host);
    }
    let default = match &args.space {
        Some(name) => name.clone(),
        None if !listed.is_empty() => {
            let options: Vec<String> = listed
                .iter()
                .map(|(name, title)| match title {
                    Some(t) if t != name => format!("{name}  ({t})"),
                    _ => name.clone(),
                })
                .collect();
            let start = config
                .default_space
                .as_ref()
                .and_then(|d| listed.iter().position(|(n, _)| n == d))
                .unwrap_or(0);
            let chosen = inquire::Select::new("Default space", options)
                .with_starting_cursor(start)
                .raw_prompt()
                .context("choosing the default space")?;
            listed[chosen.index].0.clone()
        }
        None => inquire::Text::new("Default space (its name, such as home-a)")
            .prompt()
            .context("choosing the default space")?
            .trim()
            .to_string(),
    };
    if default.is_empty() {
        bail!("no default space given");
    }
    save_space(&mut config, &default, &host);
    config.default_space = Some(default.clone());
    config.save()?;
    println!("✔ Default space: {default}. The sign-in is saved; it refreshes by itself.");
    Ok(())
}

/// Adds space `name` on `host`, keeping what is already known about it.
fn save_space(config: &mut Config, name: &str, host: &str) {
    let data_origin = config
        .space(name)
        .filter(|s| s.host == host)
        .and_then(|s| s.data_origin.clone());
    config.upsert_space(Space {
        name: name.to_string(),
        host: host.to_string(),
        data_origin,
    });
}

/// Who `users_whoami` says the CLI acts for.
pub fn acting_name(who: &Value) -> String {
    [&who["acting_for"]["name"], &who["user"]["name"]]
        .iter()
        .find_map(|v| v.as_str())
        .unwrap_or("(unknown)")
        .to_string()
}

/// The spaces in an `instances_list` answer: `(name, title)`. It may be an array, or an object
/// holding one; each entry a name, or an object with an `id` or `name`.
pub fn spaces_of(v: &Value) -> Vec<(String, Option<String>)> {
    let entries = match v {
        Value::Array(a) => a.clone(),
        Value::Object(o) => ["instances", "spaces", "items", "results"]
            .iter()
            .find_map(|k| o.get(*k).and_then(Value::as_array))
            .or_else(|| o.values().find_map(Value::as_array))
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for e in &entries {
        let (name, title) = match e {
            Value::String(s) => (Some(s.clone()), None),
            Value::Object(_) => (
                e["id"].as_str().or(e["name"].as_str()).map(String::from),
                e["title"].as_str().map(String::from),
            ),
            _ => (None, None),
        };
        if let Some(name) = name.filter(|n| !n.is_empty())
            && !out.iter().any(|(n, _)| *n == name)
        {
            out.push((name, title));
        }
    }
    out
}

/// Whether a refresh token is saved for `host`.
fn has_sign_in(store: &dyn secrets::SecretStore, host: &str) -> bool {
    store
        .get(&secrets::item::refresh_token(host))
        .ok()
        .flatten()
        .is_some()
}

fn list() -> Result<()> {
    let mut config = Config::load()?;
    let store = secrets::default_store()?;
    let mut changed = false;
    let hosts: Vec<String> = config.platforms.iter().map(|p| p.host.clone()).collect();
    for host in hosts {
        if !has_sign_in(store.as_ref(), &host) {
            continue;
        }
        let listed =
            Api::signed_in(&host).and_then(|mut api| api.call_tool("instances_list", json!({})));
        match listed {
            Ok(v) => {
                for (name, _) in spaces_of(&v) {
                    save_space(&mut config, &name, &host);
                    changed = true;
                }
            }
            Err(e) => eprintln!(
                "warning: could not refresh the spaces on {host} (showing saved ones): {e:#}"
            ),
        }
    }
    if changed {
        config.save()?;
    }
    if config.spaces.is_empty() {
        println!("No spaces yet: run `pigeon space authorize`.");
        return Ok(());
    }
    let width = config
        .spaces
        .iter()
        .map(|s| s.name.len())
        .max()
        .unwrap_or(0);
    for s in &config.spaces {
        let mark = if config.default_space.as_deref() == Some(s.name.as_str()) {
            '*'
        } else {
            ' '
        };
        println!("{mark} {:width$}  {}", s.name, s.host);
    }
    Ok(())
}

fn status() -> Result<()> {
    let config = Config::load()?;
    if config.platforms.is_empty() {
        println!("Not signed in: run `pigeon space authorize`.");
        return Ok(());
    }
    let store = secrets::default_store()?;
    for (i, p) in config.platforms.iter().enumerate() {
        if i > 0 {
            println!();
        }
        println!("Host       {}", p.host);
        println!(
            "Client     {} ({})",
            p.client_name.as_deref().unwrap_or("Pigeon CLI"),
            p.client_id
        );
        if !has_sign_in(store.as_ref(), &p.host) {
            println!("Signed in  no: not signed in (run `pigeon space authorize`)");
            continue;
        }
        match Api::signed_in(&p.host).and_then(|mut api| api.call_tool("users_whoami", json!({}))) {
            Ok(who) => println!(
                "Signed in  as {} (the sign-in refreshes by itself)",
                acting_name(&who)
            ),
            Err(e) => println!("Signed in  no: not signed in ({e:#})"),
        }
    }
    match &config.default_space {
        Some(d) => println!("\nDefault    {d}"),
        None => println!("\nDefault    (none)"),
    }
    Ok(())
}

fn use_space(name: &str) -> Result<()> {
    let mut config = Config::load()?;
    config.resolve_space(Some(name))?;
    config.default_space = Some(name.to_string());
    config.save()?;
    println!("✔ Default space: {name}");
    Ok(())
}

fn signout(args: &SignoutArgs) -> Result<()> {
    let mut config = Config::load()?;
    let store = secrets::default_store()?;
    let hosts: Vec<String> = match &args.host {
        Some(h) => vec![auth::normalize_host(h)?],
        None => config.platforms.iter().map(|p| p.host.clone()).collect(),
    };
    if hosts.is_empty() {
        println!("Not signed in.");
        return Ok(());
    }
    for host in hosts {
        let item = secrets::item::refresh_token(&host);
        if args.revoke {
            let revoked = match config.platform(&host) {
                Some(p) => {
                    let client_id = p.client_id.clone();
                    Api::signed_in(&host).and_then(|mut api| {
                        api.call_tool("oauth_revoke", json!({ "client_id": client_id }))
                    })
                }
                None => Err(anyhow::anyhow!(
                    "this computer is not registered with {host}"
                )),
            };
            match revoked {
                Ok(_) => {
                    config.platforms.retain(|p| p.host != host);
                    config.save()?;
                    println!("✔ Revoked this computer's client on {host}");
                }
                Err(e) => {
                    eprintln!("warning: could not revoke this computer's client on {host}: {e:#}")
                }
            }
        }
        store.delete(&item).context("deleting the saved sign-in")?;
        println!("✔ Signed out of {host}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spaces_from_any_shape() {
        let want = vec![
            ("home-a".to_string(), Some("Home".to_string())),
            ("tenant-a".to_string(), None),
        ];
        let arr = json!([{"id":"home-a","title":"Home"},{"name":"tenant-a"},{"x":1},"home-a"]);
        assert_eq!(spaces_of(&arr), want);
        assert_eq!(spaces_of(&json!({"instances": arr})), want);
        assert_eq!(spaces_of(&json!({"count": 2, "list": arr})), want);
        assert_eq!(
            spaces_of(&json!(["home-a"])),
            vec![("home-a".to_string(), None)]
        );
        assert!(spaces_of(&json!("nope")).is_empty());
    }

    #[test]
    fn acting_for() {
        assert_eq!(
            acting_name(&json!({"user":{"name":"svc"},"acting_for":{"name":"Person B"}})),
            "Person B"
        );
        assert_eq!(
            acting_name(&json!({"user":{"name":"Person B"},"acting_for":null})),
            "Person B"
        );
        assert_eq!(acting_name(&json!({})), "(unknown)");
    }
}

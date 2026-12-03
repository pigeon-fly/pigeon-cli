//! `pigeon space authorize` end to end, against a fake platform: discovery, registration once,
//! the loopback callback, PKCE, the code exchange.

mod auth_fake;

use std::net::TcpListener;

use auth_fake::{Fake, Home, allow, get, param};

#[test]
fn signs_in_registers_and_saves_the_refresh_token() {
    let fake = Fake::start();
    let home = Home::new();
    let run = home.sign_in(&fake, &["--space", "home-a"]);
    run.assert_no_secrets(&fake);
    assert!(run.stdout.contains("PKCE S256"), "{}", run.stdout);
    assert!(
        run.stdout
            .contains("Registering this computer as \"Pigeon CLI (")
    );
    assert!(
        run.stdout.contains("Signed in as Person B"),
        "{}",
        run.stdout
    );

    let st = fake.state();
    assert_eq!(st.registrations, 1);
    assert_eq!(st.code_exchanges, 1);
    let (name, uris) = st.clients.values().next().unwrap().clone();
    assert!(
        name.starts_with("Pigeon CLI (") && name.ends_with(')'),
        "{name}"
    );
    assert_eq!(uris.len(), 4);
    for u in &uris {
        let port: u16 = u
            .strip_prefix("http://127.0.0.1:")
            .and_then(|r| r.strip_suffix("/callback"))
            .unwrap()
            .parse()
            .unwrap();
        assert!(port >= 49152, "{u}");
    }
    // The saved refresh token is the live one; the access token is not saved.
    let saved = home.refresh_token(&fake).unwrap();
    assert!(st.refresh.contains_key(&saved));
    assert_eq!(home.secrets().len(), 1);
    let calls: Vec<&str> = st.calls.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(calls, ["users_whoami", "instances_list"]);
    assert_eq!(st.ids, [1, 2]);
    drop(st);

    let config = home.config();
    assert_eq!(config["default_space"].as_str(), Some("home-a"));
    let platform = &config["platforms"][0];
    assert_eq!(platform["host"].as_str(), Some(fake.base.as_str()));
    assert_eq!(platform["client_id"].as_str(), Some("client-1"));
    assert_eq!(platform["redirect_uris"].as_array().unwrap().len(), 4);
    let spaces: Vec<&str> = config["spaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert!(
        spaces.contains(&"home-a") && spaces.contains(&"tenant-a"),
        "{spaces:?}"
    );
    // Secrets and config are private.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(home.secrets_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn a_second_sign_in_reuses_the_registration() {
    let fake = Fake::start();
    let home = Home::new();
    home.sign_in(&fake, &["--space", "home-a"]);
    let first = home.refresh_token(&fake).unwrap();
    let run = home.sign_in(&fake, &["--space", "tenant-a"]);
    assert!(
        run.stdout.contains("Using this computer's registration"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("Registering"));
    let st = fake.state();
    assert_eq!(st.registrations, 1);
    assert_eq!(st.code_exchanges, 2);
    drop(st);
    assert_ne!(home.refresh_token(&fake).unwrap(), first);
    assert_eq!(home.config()["default_space"].as_str(), Some("tenant-a"));
}

#[test]
fn reregister_registers_again() {
    let fake = Fake::start();
    let home = Home::new();
    home.sign_in(&fake, &["--space", "home-a"]);
    home.sign_in(&fake, &["--space", "home-a", "--reregister"]);
    assert_eq!(fake.state().registrations, 2);
    assert_eq!(
        home.config()["platforms"][0]["client_id"].as_str(),
        Some("client-2")
    );
    assert_eq!(home.config()["platforms"].as_array().unwrap().len(), 1);
}

#[test]
fn registers_again_when_no_registered_port_is_free() {
    let fake = Fake::start();
    let home = Home::new();
    home.sign_in(&fake, &["--space", "home-a"]);
    let uris = fake.state().clients["client-1"].1.clone();
    let _held: Vec<TcpListener> = uris
        .iter()
        .filter_map(|u| {
            let port: u16 = u
                .trim_start_matches("http://127.0.0.1:")
                .trim_end_matches("/callback")
                .parse()
                .unwrap();
            TcpListener::bind(("127.0.0.1", port)).ok()
        })
        .collect();
    let run = home.sign_in(&fake, &["--space", "home-a"]);
    assert!(run.stdout.contains("registering again"), "{}", run.stdout);
    assert_eq!(fake.state().registrations, 2);
}

#[test]
fn a_wrong_state_and_stray_requests_are_ignored() {
    let fake = Fake::start();
    let home = Home::new();
    let run = home.authorize(&fake, &["--space", "home-a"], |url| {
        let back = allow(url);
        let state = param(&back, "state");
        assert_eq!(param(url, "state"), state);
        assert_eq!(param(url, "code_challenge_method"), "S256");
        let callback = back.split_once('?').unwrap().0;
        let origin = callback.trim_end_matches("/callback");
        // Someone else's callback: refused, and the CLI keeps waiting.
        let (status, _, _) = get(&format!("{callback}?code=stolen&state=wrong"));
        assert_eq!(status, 400);
        let (status, _, _) = get(&format!("{callback}?error=access_denied&state=wrong"));
        assert_eq!(status, 400);
        let (status, _, _) = get(&format!("{origin}/favicon.ico"));
        assert_eq!(status, 404);
        let (status, body, _) = get(&back);
        assert_eq!(status, 200);
        assert!(
            body.contains("Signed in. You can close this tab."),
            "{body}"
        );
    });
    assert!(run.status.success(), "{run:?}");
    assert!(run.stdout.contains("Signed in as Person B"));
    assert_eq!(fake.state().code_exchanges, 1);
}

#[test]
fn an_error_from_the_server_fails_the_sign_in() {
    let fake = Fake::start();
    let home = Home::new();
    let run = home.authorize(&fake, &["--space", "home-a"], |url| {
        let back = allow(url);
        let callback = back.split_once('?').unwrap().0;
        let state = param(&back, "state");
        let (status, _, _) = get(&format!(
            "{callback}?error=access_denied&error_description=the+person+did+not+allow+it&state={}",
            auth_fake::encode(&state)
        ));
        assert_eq!(status, 200);
    });
    assert!(!run.status.success());
    assert!(
        run.stderr
            .contains("access_denied: the person did not allow it"),
        "{}",
        run.stderr
    );
    assert_eq!(fake.state().code_exchanges, 0);
    assert!(home.refresh_token(&fake).is_none());
    // The registration is kept for next time.
    assert_eq!(
        home.config()["platforms"][0]["client_id"].as_str(),
        Some("client-1")
    );
}

#[test]
fn plain_http_is_refused_except_to_loopback() {
    let home = Home::new();
    let run = home.run(&[
        "space",
        "authorize",
        "--no-browser",
        "--host",
        "http://example.test",
    ]);
    assert!(!run.status.success());
    assert!(run.stderr.contains("plain HTTP"), "{}", run.stderr);
}

#[test]
fn an_unreachable_host_fails_clearly() {
    let home = Home::new();
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let host = format!("http://127.0.0.1:{port}");
    let run = home.run(&["space", "authorize", "--no-browser", "--host", &host]);
    assert!(!run.status.success());
    assert!(run.stderr.contains("could not reach"), "{}", run.stderr);
}

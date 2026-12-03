//! `pigeon space list|status|use|signout` and the API client under them (refresh rotation, a
//! 401 retried once, SSE answers), against a fake platform.

mod auth_fake;

use auth_fake::{Fake, Home};

fn signed_in() -> (Fake, Home) {
    let fake = Fake::start();
    let home = Home::new();
    home.sign_in(&fake, &["--space", "home-a"]);
    (fake, home)
}

#[test]
fn status_refreshes_and_saves_the_rotated_token() {
    let (fake, home) = signed_in();
    let before = home.refresh_token(&fake).unwrap();
    let run = home.run(&["space", "status"]);
    assert!(run.status.success(), "{run:?}");
    run.assert_no_secrets(&fake);
    assert!(run.stdout.contains(&fake.base));
    assert!(run.stdout.contains("client-1"));
    assert!(run.stdout.contains("as Person B"), "{}", run.stdout);
    assert!(run.stdout.contains("Default    home-a"), "{}", run.stdout);
    let after = home.refresh_token(&fake).unwrap();
    assert_ne!(before, after);
    let st = fake.state();
    assert_eq!(st.refreshes, 1);
    assert!(!st.refresh.contains_key(&before));
    assert!(st.refresh.contains_key(&after));
}

#[test]
fn a_401_refreshes_once_and_retries() {
    let (fake, home) = signed_in();
    fake.state().fail_401 = 1;
    let run = home.run(&["space", "status"]);
    assert!(run.status.success(), "{run:?}");
    assert!(run.stdout.contains("as Person B"), "{}", run.stdout);
    let st = fake.state();
    // One refresh to start, one more after the 401.
    assert_eq!(st.refreshes, 2);
    assert!(st.refresh.contains_key(&home.refresh_token(&fake).unwrap()));
    // The request ids go up within a run: whoami was retried with a new id.
    assert_eq!(st.ids[st.ids.len() - 1], 2);
}

#[test]
fn a_second_401_asks_to_sign_in_again() {
    let (fake, home) = signed_in();
    fake.state().fail_401 = 2;
    let run = home.run(&["space", "status"]);
    assert!(run.stdout.contains("not signed in"), "{}", run.stdout);
    assert!(run.stdout.contains("sign in again"), "{}", run.stdout);
}

#[test]
fn answers_as_an_event_stream_are_read() {
    let (fake, home) = signed_in();
    fake.state().sse = true;
    let run = home.run(&["space", "status"]);
    assert!(run.stdout.contains("as Person B"), "{run:?}");
    let run = home.run(&["space", "list"]);
    assert!(run.status.success(), "{run:?}");
    assert!(run.stdout.contains("* home-a"), "{}", run.stdout);
    assert!(run.stdout.contains("  tenant-a"), "{}", run.stdout);
}

#[test]
fn list_works_offline() {
    let (fake, home) = signed_in();
    let base = fake.base.clone();
    fake.stop();
    let run = home.run(&["space", "list"]);
    assert!(run.status.success(), "{run:?}");
    assert!(run.stdout.contains("* home-a"), "{}", run.stdout);
    assert!(run.stdout.contains(&base));
    assert!(run.stderr.contains("showing saved ones"), "{}", run.stderr);
}

#[test]
fn use_needs_a_known_space() {
    let (_fake, home) = signed_in();
    let run = home.run(&["space", "use", "elsewhere"]);
    assert!(!run.status.success());
    assert!(
        run.stderr.contains("unknown space `elsewhere`"),
        "{}",
        run.stderr
    );
    let run = home.run(&["space", "use", "tenant-a"]);
    assert!(run.status.success(), "{run:?}");
    assert_eq!(home.config()["default_space"].as_str(), Some("tenant-a"));
    let run = home.run(&["space", "list"]);
    assert!(run.stdout.contains("* tenant-a"), "{}", run.stdout);
}

#[test]
fn signout_forgets_the_sign_in_but_keeps_the_registration() {
    let (fake, home) = signed_in();
    let run = home.run(&["space", "signout"]);
    assert!(run.status.success(), "{run:?}");
    assert!(home.refresh_token(&fake).is_none());
    assert_eq!(
        home.config()["platforms"][0]["client_id"].as_str(),
        Some("client-1")
    );
    let run = home.run(&["space", "status"]);
    assert!(run.stdout.contains("not signed in"), "{}", run.stdout);
    // A sign-in afterwards reuses the registration.
    home.sign_in(&fake, &["--space", "home-a"]);
    assert_eq!(fake.state().registrations, 1);
}

#[test]
fn signout_revoke_revokes_the_client() {
    let (fake, home) = signed_in();
    let run = home.run(&["space", "signout", "--revoke"]);
    assert!(run.status.success(), "{run:?}");
    assert!(run.stdout.contains("Revoked"), "{}", run.stdout);
    let st = fake.state();
    let (name, args) = st.calls.last().unwrap();
    assert_eq!(name, "oauth_revoke");
    assert_eq!(args["client_id"], "client-1");
    assert!(st.clients.is_empty());
    drop(st);
    assert!(home.refresh_token(&fake).is_none());
    assert!(home.config()["platforms"].as_array().unwrap().is_empty());
}

#[test]
fn signout_revoke_failing_is_a_warning() {
    let (fake, home) = signed_in();
    fake.state().revoke_fails = true;
    let run = home.run(&["space", "signout", "--revoke"]);
    assert!(run.status.success(), "{run:?}");
    assert!(
        run.stderr.contains("warning: could not revoke"),
        "{}",
        run.stderr
    );
    assert!(run.stderr.contains("only an admin can"), "{}", run.stderr);
    assert!(home.refresh_token(&fake).is_none());
}

#[test]
fn not_signed_in() {
    let home = Home::new();
    let run = home.run(&["space", "status"]);
    assert!(run.status.success());
    assert!(run.stdout.contains("Not signed in"), "{}", run.stdout);
    let run = home.run(&["space", "list"]);
    assert!(run.stdout.contains("No spaces yet"), "{}", run.stdout);
}

#[test]
fn an_expired_sign_in_asks_to_sign_in_again() {
    let (fake, home) = signed_in();
    fake.state().refresh.clear();
    let run = home.run(&["space", "status"]);
    assert!(
        run.stdout.contains("expired or was revoked"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("pigeon space authorize --host"),
        "{}",
        run.stdout
    );
}

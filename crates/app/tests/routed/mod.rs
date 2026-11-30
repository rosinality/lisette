//! A fake server that answers by path from state the test changes, so
//! background requests cannot get out of step with a script. Sign-in,
//! refresh, revision date and sync are built in; anything else goes to the
//! test's `extra` handler.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use lisette_client::Endpoints;
use lisette_core::{Kdf, MasterKey, SymmetricKey, unlock::decrypt_user_key};
use nsh_testing::Headless;
use serde_json::json;

pub fn fixtures() -> HashMap<String, String> {
    include_str!("../../../core/tests/fixtures/sdk_accounts.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once('=').unwrap();
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

/// The fixture account's user key (master password "asdfasdfasdf").
pub fn user_key(f: &HashMap<String, String>) -> SymmetricKey {
    let kdf = Kdf::Pbkdf2 {
        iterations: 600_000,
    };
    let master = MasterKey::derive(b"asdfasdfasdf", "test@bitwarden.com", &kdf).unwrap();
    decrypt_user_key(&f["v1.protected_user_key"].parse().unwrap(), &master).unwrap()
}

/// A request the server saw.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub body: String,
}

type Extra = Box<dyn FnMut(&Request) -> Option<(u16, String)> + Send>;

#[derive(Default)]
pub struct Server {
    pub token: String,
    pub sync: String,
    pub revision: i64,
    pub seen: Vec<Request>,
    pub extra: Option<Extra>,
    /// Holds the next sync's answer back this long (made when asked, sent
    /// late), to let other requests overtake it.
    pub sync_delay_once: Option<Duration>,
}

impl Server {
    /// The fixture account signing in, with a refresh token.
    pub fn new(f: &HashMap<String, String>, sync: String) -> Self {
        Self {
            token: json!({ "access_token": "tok-0", "refresh_token": "ref-1",
                           "Key": f["v1.protected_user_key"] })
            .to_string(),
            sync,
            revision: 1000,
            ..Default::default()
        }
    }
}

pub fn routed_server(state: Arc<Mutex<Server>>) -> Endpoints {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let server = Arc::new(server);
    thread::spawn(move || {
        for req in server.incoming_requests() {
            let state = state.clone();
            // Each request on its own thread, so a held-back answer does
            // not hold the others.
            thread::spawn(move || answer(req, state));
        }
    });
    Endpoints::self_hosted(&base)
}

fn answer(mut req: tiny_http::Request, state: Arc<Mutex<Server>>) {
    {
        let mut body = String::new();
        req.as_reader().read_to_string(&mut body).unwrap();
        let r = Request {
            method: req.method().to_string(),
            path: req.url().to_owned(),
            body: body.clone(),
        };
        let mut s = state.lock().unwrap();
        s.seen.push(r.clone());
        let extra = s.extra.as_mut().and_then(|h| h(&r));
        let (status, answer) = if let Some(a) = extra {
            a
        } else if r.path.ends_with("/connect/token") && body.contains("grant_type=password") {
            (200, s.token.clone())
        } else if r.path.ends_with("/connect/token") {
            (
                200,
                json!({ "access_token": "tok-r", "expires_in": 3600 }).to_string(),
            )
        } else if r.path.ends_with("/accounts/revision-date") {
            (200, s.revision.to_string())
        } else if r.path.starts_with("/api/sync") {
            (200, s.sync.clone())
        } else {
            (404, String::new())
        };
        let delay = if r.path.starts_with("/api/sync") {
            s.sync_delay_once.take()
        } else {
            None
        };
        drop(s);
        if let Some(d) = delay {
            thread::sleep(d);
        }
        let _ = req.respond(tiny_http::Response::from_string(answer).with_status_code(status));
    }
}

pub fn wait(app: &mut Headless, what: &str) {
    app.wait_for(what)
        .unwrap_or_else(|e| panic!("{e}: {:?}", app.screen().texts()));
}

/// Pumps the app for `d`, so timers and tasks run.
pub fn idle(app: &mut Headless, d: Duration) {
    let until = Instant::now() + d;
    while Instant::now() < until {
        thread::sleep(Duration::from_millis(50));
        app.first_render().unwrap();
    }
}

/// The desktop window's size (the default viewport is phone-sized).
pub fn desktop(engine: &mut nsh_engine::EngineConfig) {
    engine.viewport =
        nsh_core::prelude::size(nsh_core::prelude::px(1080.0), nsh_core::prelude::px(640.0));
}

/// Signs in as the fixture account.
pub fn sign_in(app: &mut Headless) {
    wait(app, "text:Sign in to Bitwarden");
    app.type_text("id:email", "test@bitwarden.com").unwrap();
    app.type_text("id:kdf", "pbkdf2:600000").unwrap();
    app.type_text("id:password", "asdfasdfasdf").unwrap();
    app.submit("id:password").unwrap();
}

//! A scripted fake Bitwarden server for tests.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    thread,
};

use lisette_client::Endpoints;

/// Scripted answers: status, body, and an optional extra header.
pub type Script = Vec<(u16, &'static str, Option<(&'static str, &'static str)>)>;

/// A request the fake server saw.
#[derive(Debug, Clone)]
pub struct Seen {
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: String,
}

impl Seen {
    pub fn form(&self) -> HashMap<String, String> {
        self.body
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_owned(), url_decode(v)))
            .collect()
    }
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

/// Serves scripted (status, body, extra header) answers in order and
/// records each request.
pub fn fake_server(script: Script) -> (Endpoints, Arc<Mutex<Vec<Seen>>>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    thread::spawn(move || {
        for (status, body, header) in script {
            let Ok(mut req) = server.recv() else { return };
            let mut text = String::new();
            req.as_reader().read_to_string(&mut text).unwrap();
            log.lock().unwrap().push(Seen {
                path: req.url().to_owned(),
                headers: req
                    .headers()
                    .iter()
                    .map(|h| {
                        (
                            h.field.as_str().as_str().to_ascii_lowercase(),
                            h.value.as_str().to_owned(),
                        )
                    })
                    .collect(),
                body: text,
            });
            let mut resp = tiny_http::Response::from_string(body).with_status_code(status);
            if let Some((k, v)) = header {
                resp.add_header(tiny_http::Header::from_bytes(k, v).unwrap());
            }
            req.respond(resp).unwrap();
        }
    });
    (Endpoints::self_hosted(&base), seen)
}

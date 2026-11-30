//! A fake server that can hold one answer back until the test says so.

use std::{
    sync::{Arc, Mutex, mpsc},
    thread,
};

use lisette_client::Endpoints;

pub type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Answers `script` in order, recording (path, body). Before answering
/// request number `gate_at` it waits for the gate to open.
pub fn gated_server(
    script: Vec<(u16, String)>,
    gate_at: usize,
) -> (Endpoints, Seen, mpsc::Sender<()>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let (open, gate) = mpsc::channel::<()>();
    thread::spawn(move || {
        for (i, (status, body)) in script.into_iter().enumerate() {
            let Ok(mut req) = server.recv() else { return };
            let mut text = String::new();
            req.as_reader().read_to_string(&mut text).unwrap();
            log.lock().unwrap().push((req.url().to_owned(), text));
            if i == gate_at {
                let _ = gate.recv();
            }
            let _ = req.respond(tiny_http::Response::from_string(body).with_status_code(status));
        }
    });
    (Endpoints::self_hosted(&base), seen, open)
}

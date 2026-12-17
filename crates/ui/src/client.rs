//! Background overview poller. Keeps the UI in sync with the service and
//! wakes the hidden egui event loop only on a low-frequency timer or when an
//! action requests an immediate refresh.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use egui::Context;
use trustav_ipc::{call_timeout, Overview, Request, Response};

pub enum PollMsg {
    Overview(Result<Overview, String>),
}

pub struct Poller {
    pub wake: Sender<()>,
    pub rx: Receiver<PollMsg>,
    pub interval_ms: Arc<AtomicU64>,
}

pub fn spawn_poller(ctx: Context, pipe: String) -> Poller {
    let (wake_tx, wake_rx) = channel::<()>();
    let (msg_tx, msg_rx) = channel::<PollMsg>();
    let interval_ms = Arc::new(AtomicU64::new(750));
    let interval_clone = Arc::clone(&interval_ms);
    thread::Builder::new()
        .name("trustav-ui-poller".into())
        .spawn(move || loop {
            let result = call_timeout(&pipe, &Request::GetOverview, Duration::from_millis(1400));
            let msg = match result {
                Ok(Response::Overview(o)) => PollMsg::Overview(Ok(o)),
                Ok(Response::Error { message }) => PollMsg::Overview(Err(message)),
                Ok(_) => PollMsg::Overview(Err("Неожиданный ответ службы".into())),
                Err(e) => PollMsg::Overview(Err(e.to_string())),
            };
            if msg_tx.send(msg).is_err() {
                break;
            }
            ctx.request_repaint();
            let wait = Duration::from_millis(interval_clone.load(Ordering::Relaxed).clamp(250, 10_000));
            let _ = wake_rx.recv_timeout(wait);
            while wake_rx.try_recv().is_ok() {}
        })
        .ok();
    Poller {
        wake: wake_tx,
        rx: msg_rx,
        interval_ms,
    }
}

use std::fmt::{self, Write};
use std::sync::{Arc, Weak};

use parking_lot::RwLock;
use tokio::sync::broadcast;

static SUBSCRIBER: RwLock<Option<Weak<LogHub>>> = RwLock::new(None);
// JSON escaping can expand each input byte sixfold; keep either DTO below 16 KiB.
const MAX_MESSAGE_BYTES: usize = 2600;

#[derive(Default)]
struct LogMessage {
    text: String,
    prefix_closed: bool,
}

impl Write for LogMessage {
    fn write_str(&mut self, fragment: &str) -> fmt::Result {
        if self.prefix_closed {
            return Ok(());
        }
        let length = self.text.len();
        let count = fragment.floor_char_boundary(MAX_MESSAGE_BYTES - length);
        let required = length + count;
        let capacity = self.text.capacity();
        if required > capacity {
            let target = capacity
                .saturating_mul(2)
                .clamp(required, MAX_MESSAGE_BYTES);
            self.text.reserve_exact(target - length);
        }
        self.text.push_str(&fragment[..count]);
        self.prefix_closed = count < fragment.len() || required == MAX_MESSAGE_BYTES;
        Ok(())
    }
}

fn format_message(args: fmt::Arguments<'_>) -> String {
    let mut message = LogMessage::default();
    message
        .write_fmt(args)
        .expect("formatting a log message failed");
    message.text
}

#[derive(Clone)]
pub struct LogEvent {
    pub level: log::Level,
    pub time: String,
    pub message: String,
}

pub struct LogHub {
    pub sender: broadcast::Sender<LogEvent>,
}

impl LogHub {
    pub fn new() -> Self {
        Self {
            sender: broadcast::channel(1024).0,
        }
    }
    pub fn install(self: &Arc<Self>) {
        *SUBSCRIBER.write() = Some(Arc::downgrade(self));
    }
}

pub struct Writer;
impl crate::logging::LogWriter for Writer {
    fn write_log(&self, record: &log::Record, _: &str) {
        let Some(hub) = SUBSCRIBER.read().as_ref().and_then(Weak::upgrade) else {
            return;
        };
        if hub.sender.receiver_count() == 0 {
            return;
        }
        let message = format_message(*record.args());
        let _ = hub.sender.send(LogEvent {
            level: record.level(),
            time: chrono::Utc::now().to_rfc3339(),
            message,
        });
    }
    fn flush(&self) {}
}

pub fn level_name(level: log::LevelFilter) -> &'static str {
    match level {
        log::LevelFilter::Off => "silent",
        log::LevelFilter::Error => "error",
        log::LevelFilter::Warn => "warning",
        log::LevelFilter::Info => "info",
        log::LevelFilter::Debug => "debug",
        log::LevelFilter::Trace => "trace",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn control_log_formatting_keeps_only_the_initial_utf8_prefix() {
        struct Tail<'a>(&'a Cell<bool>);
        impl fmt::Display for Tail<'_> {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.set(true);
                formatter.write_str("trailing text")
            }
        }

        let tail_was_formatted = Cell::new(false);
        let prefix = "x".repeat(MAX_MESSAGE_BYTES - 1);
        let message = format_message(format_args!("{prefix}🦀{}", Tail(&tail_was_formatted)));

        assert_eq!(message, prefix);
        assert!(tail_was_formatted.get());
    }
}

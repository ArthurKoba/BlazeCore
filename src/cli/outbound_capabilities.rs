use std::io::{self, Write};

use crate::outbound_capabilities::snapshot;

const NAME: &str = "outbound-capabilities";

pub(super) fn command(args: &[String]) -> Option<i32> {
    let (name, trailing) = args.split_first()?;
    if name != NAME {
        return None;
    }
    if !trailing.is_empty() {
        eprintln!("{NAME} expects no options or arguments");
        return Some(2);
    }
    let mut stdout = io::stdout().lock();
    Some(
        match serde_json::to_writer(&mut stdout, &snapshot())
            .map_err(io::Error::other)
            .and_then(|_| writeln!(stdout))
        {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("{NAME}: {error}");
                1
            }
        },
    )
}

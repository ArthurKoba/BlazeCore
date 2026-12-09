use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

use yaml_rust2::parser::{Event, Parser, Tag};
use yaml_rust2::scanner::{Scanner, Token, TokenType};

pub(crate) const MAX_CONFIG_FILE_BYTES: u64 = 8 * 1024 * 1024;
pub(super) const MAX_CONFIG_BATCH_BYTES: u64 = 32 * 1024 * 1024;
pub(crate) const MAX_PEM_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_NAMED_PEM_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const NAMED_PEM_LIMIT_MESSAGE: &str = "combined named PEM data exceeds 32 MiB";

#[derive(Clone, Copy)]
struct Limit {
    bytes: u64,
    message: &'static str,
}

impl Limit {
    fn check(self, size: u64) -> io::Result<()> {
        if size > self.bytes {
            return Err(invalid(self.message));
        }
        Ok(())
    }

    fn read_file(self, file: File, size: u64) -> io::Result<Vec<u8>> {
        self.check(size)?;
        let mut bytes = Vec::with_capacity((size + 1) as usize);
        file.take(self.bytes + 1).read_to_end(&mut bytes)?;
        self.check(bytes.len() as u64)?;
        Ok(bytes)
    }
}

const CONFIG_FILE: Limit = Limit {
    bytes: MAX_CONFIG_FILE_BYTES,
    message: "configuration file exceeds 8 MiB",
};
const PEM_FILE: Limit = Limit {
    bytes: MAX_PEM_BYTES,
    message: "PEM file exceeds 1 MiB",
};

enum ConfigInput {
    Regular(Vec<u8>),
    #[cfg(unix)]
    Pipe(File),
}

pub(super) async fn read_config(path: &str, remaining: u64) -> io::Result<Vec<u8>> {
    let limit = if remaining < CONFIG_FILE.bytes {
        Limit {
            bytes: remaining,
            message: "combined configuration files exceed 32 MiB",
        }
    } else {
        CONFIG_FILE
    };
    let path = path.to_owned();
    let input = tokio::task::spawn_blocking(move || open_config(Path::new(&path), limit))
        .await
        .map_err(io::Error::other)??;
    match input {
        ConfigInput::Regular(bytes) => Ok(bytes),
        #[cfg(unix)]
        ConfigInput::Pipe(file) => read_config_pipe(file, limit).await,
    }
}

fn open_config(path: &Path, limit: Limit) -> io::Result<ConfigInput> {
    let file = open_input(path)?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if metadata.file_type().is_fifo() {
            return Ok(ConfigInput::Pipe(file));
        }
    }
    if !metadata.is_file() {
        return Err(invalid(
            "configuration source must be a regular file or Unix FIFO",
        ));
    }
    limit
        .read_file(file, metadata.len())
        .map(ConfigInput::Regular)
}

#[cfg(unix)]
async fn read_config_pipe(file: File, limit: Limit) -> io::Result<Vec<u8>> {
    #[cfg(not(target_os = "macos"))]
    use tokio::io::AsyncReadExt;
    use tokio::net::unix::pipe::Receiver;

    // Read readiness waits for the writer, and cancellation closes the receiver.
    let receiver = Receiver::from_file(file)?;
    #[cfg(target_os = "macos")]
    let bytes = read_pipe_without_eof_readiness(receiver, limit.bytes + 1).await?;
    #[cfg(not(target_os = "macos"))]
    let bytes = {
        let mut bytes = Vec::new();
        receiver
            .take(limit.bytes + 1)
            .read_to_end(&mut bytes)
            .await?;
        bytes
    };
    limit.check(bytes.len() as u64)?;
    Ok(bytes)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
async fn read_pipe_without_eof_readiness(
    mut receiver: tokio::net::unix::pipe::Receiver,
    max_bytes: u64,
) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let mut first = [0];
    if receiver.read(&mut first).await? == 0 {
        return Ok(Vec::new());
    }

    // Darwin wakes the reader for data but may omit the last writer's close event.
    // Once data arrives, probe the still-nonblocking descriptor for EOF directly.
    let mut tail = File::from(receiver.into_nonblocking_fd()?).take(max_bytes - 1);
    let mut bytes = Vec::from(first);
    loop {
        match tail.read_to_end(&mut bytes) {
            Ok(_) => return Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

pub(crate) fn read_pem_file(path: &Path) -> io::Result<String> {
    pem_utf8(read_pem_bytes(path)?)
}

pub(crate) fn read_pem_bytes(path: &Path) -> io::Result<Vec<u8>> {
    read_pem(path, PEM_FILE)
}

pub(super) fn read_named_pem_file(path: &Path, remaining: usize) -> io::Result<String> {
    let limit = if remaining < MAX_PEM_BYTES as usize {
        Limit {
            bytes: remaining as u64,
            message: NAMED_PEM_LIMIT_MESSAGE,
        }
    } else {
        PEM_FILE
    };
    pem_utf8(read_pem(path, limit)?)
}

fn read_pem(path: &Path, limit: Limit) -> io::Result<Vec<u8>> {
    let file = open_input(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(invalid("PEM source must be a regular file"));
    }
    limit.read_file(file, metadata.len())
}

fn pem_utf8(bytes: Vec<u8>) -> io::Result<String> {
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn open_input(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Follow symlinks for rotations and inspect the opened target before reading.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};

        // SAFETY: the live file owns the handle for the duration of this call.
        if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
            return Err(invalid("configuration and PEM sources must be disk files"));
        }
    }
    Ok(file)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Clone, Copy)]
pub(super) struct YamlBudget {
    pub(super) nodes: usize,
    pub(super) bytes: usize,
}

impl Default for YamlBudget {
    fn default() -> Self {
        Self {
            nodes: 200_000,
            bytes: 64 * 1024 * 1024,
        }
    }
}

impl YamlBudget {
    const NODE: Self = Self { nodes: 1, bytes: 0 };

    fn charge(&mut self, cost: Self) -> Result<(), String> {
        let nodes = self
            .nodes
            .checked_sub(cost.nodes)
            .ok_or("configuration YAML exceeds the 200,000 expanded node budget")?;
        let bytes = self
            .bytes
            .checked_sub(cost.bytes)
            .ok_or("configuration YAML exceeds the 64 MiB expanded scalar budget")?;
        *self = Self { nodes, bytes };
        Ok(())
    }

    fn consumed_since(self, before: Self) -> Self {
        Self {
            nodes: before.nodes - self.nodes,
            bytes: before.bytes - self.bytes,
        }
    }
}

#[derive(Default)]
struct YamlAnchors {
    complete: HashMap<usize, YamlBudget>,
    open: Vec<(usize, YamlBudget)>,
}

impl YamlAnchors {
    fn count(&mut self, budget: &mut YamlBudget, event: Event) -> Result<(), String> {
        match event {
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag) => {
                if self.open.len() == 128 {
                    return Err("configuration YAML exceeds 128 nested collections".into());
                }
                self.open.push((anchor, *budget));
                budget.charge(yaml_node(0, tag))
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let (anchor, before) = self.open.pop().expect("matching YAML collection start");
                self.record(anchor, budget.consumed_since(before));
                Ok(())
            }
            Event::Scalar(value, _, anchor, tag) => {
                let cost = yaml_node(value.len(), tag);
                budget.charge(cost)?;
                self.record(anchor, cost);
                Ok(())
            }
            Event::Alias(anchor) => {
                let cost = self
                    .complete
                    .get(&anchor)
                    .ok_or("configuration YAML contains a recursive alias")?;
                budget.charge(*cost)
            }
            _ => Ok(()),
        }
    }

    fn record(&mut self, anchor: usize, cost: YamlBudget) {
        if anchor != 0 {
            self.complete.insert(anchor, cost);
        }
    }
}

fn yaml_node(scalar_bytes: usize, tag: Option<Tag>) -> YamlBudget {
    tag.map_or(
        YamlBudget {
            bytes: scalar_bytes,
            ..YamlBudget::NODE
        },
        |tag| YamlBudget {
            nodes: 2,
            bytes: scalar_bytes + tag.handle.len() + tag.suffix.len(),
        },
    )
}

const YAML_READ_AHEAD: usize = 128 * 1024;

struct YamlReadAhead {
    limit: usize,
    remaining: Cell<usize>,
    exceeded: Cell<bool>,
}

impl YamlReadAhead {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            remaining: Cell::new(limit),
            exceeded: Cell::new(false),
        }
    }

    fn input<'a>(&'a self, text: &'a str) -> impl Iterator<Item = char> + 'a {
        text.chars().take_while(move |ch| self.consume(*ch))
    }

    fn consume(&self, ch: char) -> bool {
        // Token bursts require YAML delimiters. Scalar bodies and whitespace
        // remain subject to the source file byte limit.
        if !matches!(
            ch,
            '[' | ']'
                | '{'
                | '}'
                | ','
                | ':'
                | '?'
                | '-'
                | '&'
                | '*'
                | '!'
                | '%'
                | '\''
                | '"'
                | '|'
                | '>'
                | '#'
        ) {
            return true;
        }
        let Some(remaining) = self.remaining.get().checked_sub(1) else {
            self.exceeded.set(true);
            return false;
        };
        self.remaining.set(remaining);
        true
    }

    fn next<T>(&self, read: impl FnOnce() -> T) -> Result<T, String> {
        self.remaining.set(self.limit);
        let result = read();
        if self.exceeded.get() {
            return Err(
                "configuration YAML parser read-ahead exceeds 131072 delimiter characters".into(),
            );
        }
        Ok(result)
    }
}

fn check_unique_anchor_names(text: &str, read_ahead_limit: usize) -> Result<(), String> {
    let mut names = HashSet::new();
    let read_ahead = YamlReadAhead::new(read_ahead_limit);
    let mut scanner = Scanner::new(read_ahead.input(text));
    while let Some(Token(_, kind)) = read_ahead.next(|| scanner.next())? {
        if let TokenType::Anchor(name) = kind
            && !names.insert(name)
        {
            return Err("configuration YAML anchor names must be unique".into());
        }
    }
    Ok(())
}

pub(super) fn check_yaml(text: &str, budget: &mut YamlBudget) -> Result<(), String> {
    check_yaml_with_read_ahead(text, budget, YAML_READ_AHEAD)
}

fn check_yaml_with_read_ahead(
    text: &str,
    budget: &mut YamlBudget,
    read_ahead_limit: usize,
) -> Result<(), String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let read_ahead = YamlReadAhead::new(read_ahead_limit);
    let mut parser = Parser::new(read_ahead.input(text));
    let mut anchors = YamlAnchors::default();
    let mut document_started = false;
    loop {
        let (event, _) = read_ahead.next(|| parser.next_token())?.map_err(|error| {
            let mark = error.marker();
            format!(
                "invalid configuration YAML at line {} column {}",
                mark.line(),
                mark.col() + 1
            )
        })?;
        match event {
            Event::StreamEnd => break,
            Event::DocumentStart if document_started => {
                return Err("configuration YAML must contain a single document".into());
            }
            Event::DocumentStart => document_started = true,
            _ => anchors.count(budget, event)?,
        }
    }
    // yaml-rust2 assigns monotonically increasing IDs while serde_yaml uses the
    // current name count. Repeated names can give both parsers different targets.
    if anchors.complete.len() > 1 {
        check_unique_anchor_names(text, read_ahead_limit)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn nonblocking_pipe_tail_reads_until_writer_closes() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, receiver) = tokio::net::unix::pipe::pipe().unwrap();
        writer.write_all(b"a").await.unwrap();
        let mut read = std::pin::pin!(read_pipe_without_eof_readiness(receiver, 4));
        assert!(futures::poll!(&mut read).is_pending());
        writer.write_all(b"bc").await.unwrap();
        drop(writer);
        assert_eq!(read.await.unwrap(), b"abc");
    }

    #[test]
    fn yaml_read_ahead_stops_a_dense_flow_key_before_budget_accounting() {
        let error = check_yaml_with_read_ahead(
            "{[a,b,c,d,e,f,g,h,i,j]: value}",
            &mut YamlBudget::default(),
            8,
        )
        .unwrap_err();
        assert!(error.contains("parser read-ahead"), "{error}");
    }

    #[test]
    fn yaml_read_ahead_allows_long_scalars_and_whitespace_with_aliases() {
        let scalar = "data".repeat(256);
        let whitespace = " ".repeat(1024);
        let text = format!("[&a \"{scalar}\", *a, &b value, *b]{whitespace}");
        check_yaml_with_read_ahead(&text, &mut YamlBudget::default(), 16).unwrap();
    }

    #[test]
    fn yaml_budget_counts_expanded_aliases_and_mapping_keys() {
        let nested = "[&a 'é', &b [*a, *a], *b]";
        let key = "[{? &k [aa] : bb}, {? *k : cc}]";
        for (text, nodes, bytes) in [(nested, 8, 10), (key, 9, 8)] {
            let mut exact = YamlBudget { nodes, bytes };
            check_yaml(text, &mut exact).unwrap();
            assert_eq!(exact.nodes, 0);
            assert_eq!(exact.bytes, 0);
            assert!(
                check_yaml(
                    text,
                    &mut YamlBudget {
                        nodes: nodes - 1,
                        bytes
                    }
                )
                .unwrap_err()
                .contains("node budget")
            );
            assert!(
                check_yaml(
                    text,
                    &mut YamlBudget {
                        nodes,
                        bytes: bytes - 1
                    }
                )
                .unwrap_err()
                .contains("scalar budget")
            );
        }
    }

    #[test]
    fn yaml_rejects_recursive_aliases_and_multiple_documents() {
        for (text, expected) in [
            ("[&a [*a]]", "recursive alias"),
            ("[&a x, &a y, *a, &b [x, y]]", "anchor names must be unique"),
            ("---\n[]\n---\n[]", "single document"),
        ] {
            assert!(
                check_yaml(text, &mut YamlBudget::default())
                    .unwrap_err()
                    .contains(expected)
            );
        }
    }
}

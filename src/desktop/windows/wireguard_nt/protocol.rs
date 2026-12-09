//! Bounded typed control only: no payload frames, shell commands or private keys.
use crate::config::windows_wireguard::WindowsWireguardPlan;
use serde::{Deserialize, Serialize};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
pub(super) const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
// An authenticated request may need driver, route and WFP transactions before replying.
pub(super) const OPERATION_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_FRAME: usize = 1024 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", content = "data", deny_unknown_fields)]
pub(super) enum Request {
    Prepare(WindowsWireguardPlan),
    Activate,
    Verify,
    Deactivate,
    Release,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reply {
    pub error: Option<String>,
}
pub(super) async fn timeout<T>(
    deadline: Duration,
    operation: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(deadline, operation)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "native guard control timeout"))?
}
pub(super) async fn read<T: serde::de::DeserializeOwned>(
    pipe: &mut (impl AsyncRead + Unpin),
) -> io::Result<T> {
    let size = pipe.read_u32_le().await? as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid native guard frame size",
        ));
    }
    let mut buffer = vec![0u8; size];
    pipe.read_exact(&mut buffer).await?;
    serde_json::from_slice(&buffer).map_err(io::Error::other)
}
pub(super) async fn write<T: Serialize>(
    pipe: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> io::Result<()> {
    let data = serde_json::to_vec(value).map_err(io::Error::other)?;
    if data.is_empty() || data.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native guard frame exceeds bound",
        ));
    }
    timeout(CONTROL_TIMEOUT, async {
        pipe.write_u32_le(data.len() as u32).await?;
        pipe.write_all(&data).await?;
        pipe.flush().await
    })
    .await
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn oversized_and_unknown_requests_fail_before_execution() {
        let (mut a, mut b) = tokio::io::duplex(16);
        a.write_u32_le((MAX_FRAME + 1) as u32).await.unwrap();
        assert!(read::<Request>(&mut b).await.is_err());
        assert!(
            serde_json::from_str::<Request>(r#"{"operation":"shell","data":"anything"}"#).is_err()
        );
    }
}

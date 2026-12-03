//! Stages a binary an administrator queued for this node.
//!
//! The download is verified against the checksum the platform sent and only
//! then moved into place. Applying it is left to the node's own restart, so a
//! failed download never replaces a working executable.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use futures::StreamExt;
use sha2::{Digest, Sha256};

/// Downloads `url` into `dir` and returns the staged path once the SHA-256 matches.
///
/// A partial file is kept under `<sha256>.part` while it downloads and removed
/// on any mismatch, so `dir` never holds something that merely looks staged.
pub async fn download(url: &str, sha256: &str, dir: &Path) -> Result<PathBuf> {
    let expected = sha256.to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("the platform sent an invalid checksum");
    }
    tokio::fs::create_dir_all(dir).await.with_context(|| format!("creating {}", dir.display()))?;
    // reqwest is built without a bundled provider; installing twice is harmless.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let staged = dir.join(&expected);
    if tokio::fs::try_exists(&staged).await.unwrap_or(false) {
        return Ok(staged);
    }
    let partial = dir.join(format!("{expected}.part"));
    let response = reqwest::Client::new().get(url).send().await.with_context(|| format!("downloading {url}"))?;
    let response = response.error_for_status().context("the download was rejected")?;
    let mut file = tokio::fs::File::create(&partial).await.with_context(|| format!("creating {}", partial.display()))?;
    let mut hasher = Sha256::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("reading the download failed")?;
        hasher.update(&chunk);
        tokio::io::AsyncWriteExt::write_all(&mut file, &chunk).await.context("writing the download failed")?;
    }
    tokio::io::AsyncWriteExt::flush(&mut file).await.context("flushing the download failed")?;
    drop(file);
    let actual: String = hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect();
    if actual != expected {
        let _ = tokio::fs::remove_file(&partial).await;
        bail!("checksum mismatch: expected {expected}, got {actual}");
    }
    tokio::fs::rename(&partial, &staged).await.with_context(|| format!("moving the download to {}", staged.display()))?;
    Ok(staged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    async fn serve(body: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut request).await;
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                });
            }
        });
        format!("http://{address}/app.bin")
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[tokio::test]
    async fn stages_a_matching_download_and_rejects_a_mismatch() {
        let dir = std::env::temp_dir().join(format!("fasttier-upgrade-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let url = serve(b"new binary").await;
        let good = hex(&Sha256::digest(b"new binary"));
        let staged = download(&url, &good.to_uppercase(), &dir).await.unwrap();
        assert_eq!(staged, dir.join(&good));
        assert_eq!(tokio::fs::read(&staged).await.unwrap(), b"new binary");
        // The second call reuses the verified file instead of downloading again.
        assert_eq!(download(&url, &good, &dir).await.unwrap(), staged);

        let error = download(&url, &"0".repeat(64), &dir).await.unwrap_err();
        assert!(format!("{error:#}").contains("checksum mismatch"), "{error:#}");
        assert!(!tokio::fs::try_exists(dir.join(format!("{}.part", "0".repeat(64)))).await.unwrap());
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}

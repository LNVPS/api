use crate::host::DiskReader;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const READ_BUFFER_BYTES: usize = 4 * 1024 * 1024;

pub fn larger_of_destination_fs_block_and_source_sector(
    destination_fs_block: u64,
    source_sector: Option<u64>,
) -> u64 {
    destination_fs_block.max(source_sector.unwrap_or(0)).max(1)
}

#[derive(Clone, Default)]
pub struct SparseProbe {
    data_bytes: Arc<AtomicU64>,
}

impl SparseProbe {
    pub fn data_bytes(&self) -> u64 {
        self.data_bytes.load(Ordering::SeqCst)
    }
}

pub fn encode_sparse(source: DiskReader, block: u64) -> (DiskReader, SparseProbe) {
    let probe = SparseProbe::default();
    let (tx, rx) = tokio::io::duplex(READ_BUFFER_BYTES);
    let counter = probe.data_bytes.clone();
    tokio::spawn(async move {
        if let Err(e) = pump(source, tx, block.max(1) as usize, counter).await {
            log::warn!("sparse disk encoder stopped: {e}");
        }
    });
    (Box::pin(rx), probe)
}

async fn fill(source: &mut DiskReader, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = source.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

async fn pump(
    mut source: DiskReader,
    mut tx: impl AsyncWrite + Unpin,
    block: usize,
    data_bytes: Arc<AtomicU64>,
) -> std::io::Result<()> {
    let capacity = (READ_BUFFER_BYTES / block).max(1) * block;
    let mut buf = vec![0u8; capacity];
    let mut offset = 0u64;
    loop {
        let n = fill(&mut source, &mut buf).await?;
        if n == 0 {
            break;
        }
        let mut run_start: Option<usize> = None;
        let mut pos = 0;
        while pos < n {
            let end = (pos + block).min(n);
            let zero = buf[pos..end].iter().all(|b| *b == 0);
            match (zero, run_start) {
                (false, None) => run_start = Some(pos),
                (true, Some(start)) => {
                    send_run(
                        &mut tx,
                        &buf[start..pos],
                        offset + start as u64,
                        &data_bytes,
                    )
                    .await?;
                    run_start = None;
                }
                _ => {}
            }
            pos = end;
        }
        if let Some(start) = run_start {
            send_run(&mut tx, &buf[start..n], offset + start as u64, &data_bytes).await?;
        }
        offset += n as u64;
        if n < capacity {
            break;
        }
    }
    let sent = data_bytes.load(Ordering::SeqCst);
    tx.write_all(format!("E {offset} {sent}\n").as_bytes())
        .await?;
    tx.shutdown().await
}

async fn send_run(
    tx: &mut (impl AsyncWrite + Unpin),
    data: &[u8],
    offset: u64,
    data_bytes: &AtomicU64,
) -> std::io::Result<()> {
    tx.write_all(format!("D {offset} {}\n", data.len()).as_bytes())
        .await?;
    tx.write_all(data).await?;
    data_bytes.fetch_add(data.len() as u64, Ordering::SeqCst);
    Ok(())
}

pub fn decode_sparse(wire: &[u8]) -> Result<(Vec<u8>, u64), String> {
    let mut image: Vec<u8> = Vec::new();
    let mut data = 0u64;
    let mut pos = 0usize;
    loop {
        let end = wire[pos..]
            .iter()
            .position(|b| *b == b'\n')
            .ok_or("stream ended without a trailer")?;
        let header = std::str::from_utf8(&wire[pos..pos + end]).map_err(|e| e.to_string())?;
        pos += end + 1;
        let mut parts = header.split(' ');
        let kind = parts.next().unwrap_or_default();
        let a: u64 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or("bad record")?;
        let b: u64 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or("bad record")?;
        match kind {
            "D" => {
                let stop = pos + b as usize;
                let payload = wire.get(pos..stop).ok_or("short data record")?;
                if image.len() < a as usize + payload.len() {
                    image.resize(a as usize + payload.len(), 0);
                }
                image[a as usize..a as usize + payload.len()].copy_from_slice(payload);
                data += b;
                pos = stop;
            }
            "E" => {
                if b != data {
                    return Err(format!("trailer says {b} data bytes, received {data}"));
                }
                image.resize(a as usize, 0);
                return Ok((image, data));
            }
            other => return Err(format!("bad record {other}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn decoding_the_wire_gives_back_the_image() {
        let mut image = vec![0u8; 20_000];
        image[100..300].fill(4);
        image[19_990..].fill(8);
        let (wire, data) = encoded(image.clone(), 512).await;
        assert_eq!(decode_sparse(&wire).unwrap(), (image, data));
    }

    async fn encoded(image: Vec<u8>, block: u64) -> (Vec<u8>, u64) {
        let (mut reader, probe) = encode_sparse(Box::pin(std::io::Cursor::new(image)), block);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        (out, probe.data_bytes())
    }

    #[tokio::test]
    async fn an_all_zero_disk_sends_no_data() {
        let (wire, data) = encoded(vec![0; 10_000], 512).await;
        assert_eq!(data, 0);
        assert_eq!(wire, b"E 10000 0\n");
    }

    #[tokio::test]
    async fn only_non_zero_blocks_are_sent_with_their_offsets() {
        let mut image = vec![0u8; 4096];
        image[1024..1030].copy_from_slice(b"abcdef");
        let (wire, data) = encoded(image, 512).await;
        assert_eq!(data, 512);
        let mut want = b"D 1024 512\n".to_vec();
        want.extend_from_slice(b"abcdef");
        want.extend(std::iter::repeat_n(0u8, 506));
        want.extend_from_slice(b"E 4096 512\n");
        assert_eq!(wire, want);
    }

    #[tokio::test]
    async fn a_partial_last_block_is_kept_or_skipped_by_its_own_content() {
        let mut image = vec![0u8; 1000];
        let (wire, data) = encoded(image.clone(), 512).await;
        assert_eq!((data, wire), (0, b"E 1000 0\n".to_vec()));
        image[999] = 9;
        let (wire, data) = encoded(image, 512).await;
        assert_eq!(data, 488);
        assert!(wire.starts_with(b"D 512 488\n"));
    }

    #[test]
    fn block_size_is_the_larger_of_destination_fs_block_and_source_sector() {
        assert_eq!(
            larger_of_destination_fs_block_and_source_sector(4096, None),
            4096
        );
        assert_eq!(
            larger_of_destination_fs_block_and_source_sector(512, Some(4096)),
            4096
        );
        assert_eq!(larger_of_destination_fs_block_and_source_sector(0, None), 1);
    }
}

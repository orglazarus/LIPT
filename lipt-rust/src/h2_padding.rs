// SPDX-License-Identifier: MPL-2.0
//! Optional framing extension negotiated inside the encrypted HTTP/2 headers.
use crate::wire::choose;
use anyhow::{Result, ensure};
use bytes::BytesMut;

pub(crate) const HEADER: &str = "lipt-padding";
pub(crate) const VERSION: &str = "1";
const TYPE: u8 = 10;
const MAX: usize = 96;

// One trailer per queued batch, no delay and no traffic when the tunnel is idle.
// Keep added bytes below one eighth of each batch (including the four-byte header).
pub(crate) fn append(batch: &mut BytesMut) -> Result<()> {
    let budget = (batch.len() / 8)
        .min(MAX + 4)
        .min((16 * 1024usize).saturating_sub(batch.len()));
    if budget < 4 {
        return Ok(());
    }
    let len = choose((budget - 3) as u8)?;
    batch.extend_from_slice(&[2, TYPE, 0, len as u8]);
    batch.resize(batch.len() + len, 0);
    Ok(())
}

pub(crate) fn length(header: &[u8], negotiated: bool) -> Result<Option<usize>> {
    if !negotiated || header[1] != TYPE {
        return Ok(None);
    }
    let len = u16::from_be_bytes([header[2], header[3]]) as usize;
    ensure!(header[0] == 2 && len <= MAX, "invalid H2 padding");
    Ok(Some(len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{link::Parser, wire::ACK};
    use tokio::sync::mpsc;

    #[test]
    fn padding_respects_byte_and_frame_budgets() {
        for size in [20, 32, 500, 1284, 16380, 16381, 16384] {
            let mut batch = BytesMut::zeroed(size);
            append(&mut batch).unwrap();
            assert!(batch.len() - size <= (size / 8).min(100));
            assert!(batch.len() <= 16384);
        }
    }

    #[tokio::test]
    async fn segmented_padding_requires_negotiation_and_preserves_next_frame() {
        let (sender, mut received) = mpsc::channel(2);
        let mut parser = Parser::new();
        for part in [&[2, TYPE, 0][..], &[2, 0], &[0, 2, ACK, 0, 0]] {
            parser.feed_h2(part, &sender, true).await.unwrap();
        }
        assert_eq!(received.recv().await.unwrap().unwrap().0, ACK);
        assert!(received.try_recv().is_err());
        assert!(Parser::new().feed(&[2, TYPE, 0, 0], &sender).await.is_err());
        assert!(
            parser
                .feed_h2(&[2, TYPE, 0, 97], &sender, true)
                .await
                .is_err()
        );
    }
}

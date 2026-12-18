//! Local, bounded framing. Never parse, log or retain VP payloads.
use anyhow::{Result, ensure};
use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

include!(concat!(env!("OUT_DIR"), "/veil.link.v1.rs"));
pub mod management;

pub const VP: &[u8] = b"veil/vp/1";
pub const PAIR: &[u8] = b"veil/pair/1";
pub const MAX_FRAME: usize = 64 * 1024;

pub async fn read<M: Message + Default>(r: &mut (impl AsyncRead + Unpin)) -> Result<M> {
    let len = r.read_u32().await? as usize;
    ensure!((1..=MAX_FRAME).contains(&len), "invalid_length");
    let mut buf = Zeroizing::new(vec![0; len]);
    r.read_exact(&mut buf).await?;
    Ok(M::decode(buf.as_slice())?)
}

pub async fn write<M: Message>(w: &mut (impl AsyncWrite + Unpin), msg: &M) -> Result<()> {
    let len = msg.encoded_len();
    ensure!((1..=MAX_FRAME).contains(&len), "invalid_length");
    let buf = Zeroizing::new(msg.encode_to_vec());
    w.write_u32(len as u32).await?;
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

#[tokio::test]
async fn bounded_framing() {
    let cmd = Command {
        id: 1,
        operation: Some(command::Operation::Status(true)),
    };
    let mut out = Vec::new();
    write(&mut out, &cmd).await.unwrap();
    assert_eq!(read::<Command>(&mut out.as_slice()).await.unwrap(), cmd);
    for invalid in [0u32, MAX_FRAME as u32 + 1, 7] {
        assert!(
            read::<Command>(&mut invalid.to_be_bytes().as_slice())
                .await
                .is_err()
        );
    }
}

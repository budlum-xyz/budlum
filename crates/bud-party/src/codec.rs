//! The messages of `/budlum/bud/party/1` on a libp2p stream.

use bud_core::party::{wire, PartyError};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{request_response, StreamProtocol};
use std::io;

/// Read a whole message of at most `limit` bytes.
///
/// # Errors
///
/// The stream's, or a longer message.
pub async fn read_bounded_bytes<T>(io: &mut T, limit: usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut buf = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut limited = io.take(cap);
    limited.read_to_end(&mut buf).await?;
    if buf.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("B.U.D. frame exceeds {limit} bytes"),
        ));
    }
    Ok(buf)
}

/// `/budlum/bud/party/1`: party requests and answers in their canonical
/// encoding, each bounded before it is read.
#[derive(Debug, Clone, Default)]
pub struct BudPartyCodec;

fn party_wire(e: PartyError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

impl request_response::Codec for BudPartyCodec {
    type Protocol = StreamProtocol;
    type Request = wire::PartyRequest;
    type Response = wire::PartyResponse;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_bounded_bytes(io, wire::MAX_PARTY_REQUEST_BYTES).await?;
        wire::PartyRequest::decode(&bytes).map_err(party_wire)
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_bounded_bytes(io, wire::MAX_PARTY_RESPONSE_BYTES).await?;
        wire::PartyResponse::decode(&bytes).map_err(party_wire)
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&req.encode()).await?;
        io.close().await?;
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        resp: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&resp.encode()).await?;
        io.close().await?;
        Ok(())
    }
}

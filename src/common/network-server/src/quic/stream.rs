// Copyright 2023 RobustMQ Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use bytes::{BufMut, BytesMut};
use common_base::error::common::CommonError;
use common_base::error::ResultCommonError;
use protocol::codec::RobustMQCodec;
use protocol::codec::RobustMQCodecWrapper;
use quinn::{RecvStream, SendStream};
use tokio::io::AsyncReadExt;
use tokio_util::codec::{Decoder, Encoder};
use tracing::{debug, info};

// Write Stream
pub struct QuicFramedWriteStream {
    write_stream: SendStream,
    codec: RobustMQCodec,
}

impl QuicFramedWriteStream {
    pub fn new(write_stream: SendStream, codec: RobustMQCodec) -> Self {
        Self {
            write_stream,
            codec,
        }
    }

    pub async fn send(&mut self, packet: RobustMQCodecWrapper) -> ResultCommonError {
        let mut bytes_mut = BytesMut::new();
        self.codec.encode(packet, &mut bytes_mut)?;
        let data_length = bytes_mut.len();

        debug!(
            "send stream data len: {}, data: {:x?}",
            data_length, &bytes_mut
        );

        let mut buf = BytesMut::with_capacity(4 + data_length);
        buf.put_u32(data_length as u32);
        buf.put_slice(&bytes_mut);

        if !bytes_mut.is_empty() {
            self.write_stream.write_all(&buf).await?;
        }
        Ok(())
    }
}

/// Encode a packet using the QUIC length-prefix framing protocol.
///
/// The wire format is: [4-byte big-endian u32 length][encoded packet data].
/// This function is extracted from `QuicFramedWriteStream::send` to enable
/// unit testing without requiring a real QUIC `SendStream`.
pub fn encode_quic_frame(
    codec: &mut RobustMQCodec,
    packet: RobustMQCodecWrapper,
) -> Result<BytesMut, CommonError> {
    let mut bytes_mut = BytesMut::new();
    codec.encode(packet, &mut bytes_mut)?;
    let data_length = bytes_mut.len();

    let mut buf = BytesMut::with_capacity(4 + data_length);
    buf.put_u32(data_length as u32);
    buf.put_slice(&bytes_mut);
    Ok(buf)
}

/// Decode a packet from a QUIC length-prefix framed buffer.
///
/// Expects the wire format: [4-byte big-endian u32 length][encoded packet data].
/// This function is extracted from `QuicFramedReadStream::receive` to enable
/// unit testing without requiring a real QUIC `RecvStream`.
pub fn decode_quic_frame(
    codec: &mut RobustMQCodec,
    buf: &mut BytesMut,
) -> Result<Option<RobustMQCodecWrapper>, CommonError> {
    use bytes::Buf;

    if buf.len() < 4 {
        return Err(CommonError::CommonError(
            "Buffer too short for length prefix".to_string(),
        ));
    }
    let data_length = buf.get_u32() as usize;
    if buf.len() < data_length {
        return Err(CommonError::CommonError(
            "Buffer too short for declared data length".to_string(),
        ));
    }

    let mut decode_bytes = buf.split_to(data_length);
    if !decode_bytes.is_empty() {
        return codec.decode(&mut decode_bytes);
    }
    Ok(None)
}

// Read Stream
pub struct QuicFramedReadStream {
    read_stream: RecvStream,
    codec: RobustMQCodec,
}

impl QuicFramedReadStream {
    pub fn new(read_stream: RecvStream, codec: RobustMQCodec) -> Self {
        Self { read_stream, codec }
    }

    #[allow(clippy::result_large_err)]
    pub async fn receive(&mut self) -> Result<Option<RobustMQCodecWrapper>, CommonError> {
        let data_length = self.read_stream.read_u32().await? as usize;
        info!("Expected to read {} bytes from stream", data_length);

        let mut body = vec![0u8; data_length];
        let mut decode_bytes = BytesMut::with_capacity(data_length);

        self.read_stream.read_exact(&mut body).await?;
        decode_bytes.extend_from_slice(&body);

        debug!(
            "read stream data len: {}, data: {:?}",
            decode_bytes.len(),
            decode_bytes
        );

        if !decode_bytes.is_empty() {
            return self.codec.decode(&mut decode_bytes);
        }

        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{Buf, BufMut, BytesMut};
    use protocol::codec::{RobustMQCodec, RobustMQCodecWrapper};
    use protocol::mqtt::codec::MqttPacketWrapper;
    use protocol::mqtt::common::{Connect, MqttPacket};
    use tokio_util::codec::{Decoder, Encoder};

    /// Helper: build an MQTTv4 Connect packet wrapped for the RobustMQ codec.
    fn build_connect_packet(client_id: &str) -> RobustMQCodecWrapper {
        let connect = Connect {
            keep_alive: 60,
            client_id: client_id.to_string(),
            clean_session: true,
        };
        RobustMQCodecWrapper::MQTT(MqttPacketWrapper {
            protocol_version: 4,
            packet: MqttPacket::Connect(4, connect, None, None, None, None),
        })
    }

    /// Regression test for the QUIC packet length bug (fixed in 7de01d19).
    ///
    /// **Bug:** The old QUIC framing code sent raw encoded bytes without a
    /// length prefix, and the receiver used `read_to_end(1024)` which would
    /// silently truncate packets larger than 1024 bytes.
    ///
    /// **Fix:** A 4-byte big-endian u32 length prefix is now prepended to
    /// every packet on the wire: `[u32 length][encoded data]`.
    ///
    /// This test verifies that:
    /// 1. The fixed framing format contains the correct 4-byte length prefix.
    /// 2. A round-trip encode→decode through the length-prefixed frame succeeds.
    /// 3. The old (buggy) framing format (no length prefix) fails to decode.
    #[test]
    fn test_quic_frame_has_length_prefix() {
        let mut codec = RobustMQCodec::new();
        let packet = build_connect_packet("test_client");

        let framed = encode_quic_frame(&mut codec, packet).unwrap();

        // The first 4 bytes must be a big-endian u32 representing the payload length.
        assert!(
            framed.len() > 4,
            "Framed buffer must be longer than the 4-byte prefix"
        );
        let declared_len =
            u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
        assert_eq!(
            declared_len,
            framed.len() - 4,
            "Length prefix must equal the remaining payload size"
        );
    }

    #[test]
    fn test_quic_frame_roundtrip_connect_packet() {
        let mut enc_codec = RobustMQCodec::new();
        let mut dec_codec = RobustMQCodec::new();
        let packet = build_connect_packet("roundtrip_client");

        let mut framed = encode_quic_frame(&mut enc_codec, packet).unwrap();
        let decoded = decode_quic_frame(&mut dec_codec, &mut framed)
            .expect("decode must succeed")
            .expect("decoded packet must not be None");

        // Verify the decoded packet is a Connect with the correct client ID.
        match decoded {
            RobustMQCodecWrapper::MQTT(wrapper) => match wrapper.packet {
                MqttPacket::Connect(_, connect, _, _, _, _) => {
                    assert_eq!(connect.client_id, "roundtrip_client");
                    assert_eq!(connect.keep_alive, 60);
                    assert!(connect.clean_session);
                }
                other => panic!("Expected Connect packet, got {:?}", other),
            },
            other => panic!("Expected MQTT wrapper, got {:?}", other),
        }
    }

    /// Demonstrates that the old (pre-fix) framing — raw encoded bytes without
    /// a length prefix — cannot be decoded by the fixed receiver logic.
    ///
    /// Before the fix, the sender wrote the encoded packet directly:
    ///   `write_all(encoded_bytes)`
    /// The fixed receiver now expects:
    ///   `[4-byte u32 length][encoded_bytes]`
    ///
    /// If raw bytes (old format) are fed to the new decoder, the first 4 bytes
    /// are misinterpreted as a length, producing a nonsensical value that does
    /// not match the remaining buffer — so decoding must fail.
    #[test]
    fn test_old_format_without_length_prefix_fails() {
        let mut codec = RobustMQCodec::new();
        let packet = build_connect_packet("old_format_client");

        // Simulate old (buggy) behaviour: encode without length prefix.
        let mut raw_bytes = BytesMut::new();
        codec.encode(packet, &mut raw_bytes).unwrap();

        // Feed the raw bytes to the new decoder that expects a length prefix.
        let mut dec_codec = RobustMQCodec::new();
        let result = decode_quic_frame(&mut dec_codec, &mut raw_bytes);

        // The first 4 bytes of a raw MQTT Connect packet (0x10 ...) will be
        // interpreted as a u32 length value, which will almost certainly be
        // larger than the remaining buffer — causing a "too short" error.
        assert!(
            result.is_err(),
            "Old format (no length prefix) must fail with the fixed decoder"
        );
    }

    /// Regression: the old receiver used `read_to_end(1024)`, silently
    /// truncating packets larger than 1024 bytes. Verify that the fixed
    /// framing protocol handles packets well above that threshold.
    #[test]
    fn test_quic_frame_large_packet_exceeding_old_limit() {
        // Build a Connect packet with a client_id larger than 1024 bytes,
        // which would have been truncated by the old `read_to_end(1024)`.
        let large_client_id: String = "X".repeat(2000);
        let mut enc_codec = RobustMQCodec::new();
        let mut dec_codec = RobustMQCodec::new();
        let packet = build_connect_packet(&large_client_id);

        let mut framed = encode_quic_frame(&mut enc_codec, packet).unwrap();

        // The total wire size must exceed the old 1024-byte limit.
        assert!(
            framed.len() > 1024,
            "Framed packet must exceed old 1024-byte read_to_end limit"
        );

        // Verify the length prefix is correct.
        let declared_len =
            u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
        assert_eq!(declared_len, framed.len() - 4);

        // Full round-trip must succeed.
        let decoded = decode_quic_frame(&mut dec_codec, &mut framed)
            .expect("decode must succeed for large packet")
            .expect("decoded packet must not be None");

        match decoded {
            RobustMQCodecWrapper::MQTT(wrapper) => match wrapper.packet {
                MqttPacket::Connect(_, connect, _, _, _, _) => {
                    assert_eq!(connect.client_id, large_client_id);
                }
                other => panic!("Expected Connect packet, got {:?}", other),
            },
            other => panic!("Expected MQTT wrapper, got {:?}", other),
        }
    }

    /// Verify that a truncated buffer (simulating the old `read_to_end(1024)`
    /// behaviour on a packet larger than 1024 bytes) fails to decode properly.
    #[test]
    fn test_truncated_packet_fails_to_decode() {
        let large_client_id: String = "Y".repeat(2000);
        let mut enc_codec = RobustMQCodec::new();
        let packet = build_connect_packet(&large_client_id);

        let framed = encode_quic_frame(&mut enc_codec, packet).unwrap();
        assert!(framed.len() > 1024);

        // Simulate old behaviour: truncate to 1024 bytes (as read_to_end(1024) would).
        let mut truncated = BytesMut::from(&framed[..1024]);

        let mut dec_codec = RobustMQCodec::new();
        let result = decode_quic_frame(&mut dec_codec, &mut truncated);

        // The declared length in the prefix is larger than the truncated buffer,
        // so decoding must fail.
        assert!(
            result.is_err(),
            "Truncated packet must fail to decode"
        );
    }
}

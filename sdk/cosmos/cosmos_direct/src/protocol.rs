// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

//! RNTBD (direct-mode) frame and token codec.
//!
//! Wire format validated end-to-end against a live Cosmos account; see the
//! project memory note "Cosmos RNTBD direct protocol" for the reverse-engineered
//! details. All integers are little-endian.

/// A metadata token value. Only the variants direct mode actually uses.
#[derive(Clone, Debug, PartialEq)]
pub enum TokenValue {
    Byte(u8),
    ULong(u32),
    Long(i32),
    ULongLong(u64),
    LongLong(i64),
    SmallString(String),
    String(String),
    ULongString(String),
    SmallBytes(Vec<u8>),
    Bytes(Vec<u8>),
    ULongBytes(Vec<u8>),
    Float(f32),
    Double(f64),
}

impl TokenValue {
    fn type_byte(&self) -> u8 {
        match self {
            Self::Byte(_) => 0x00,
            Self::ULong(_) => 0x02,
            Self::Long(_) => 0x03,
            Self::ULongLong(_) => 0x04,
            Self::LongLong(_) => 0x05,
            Self::SmallString(_) => 0x07,
            Self::String(_) => 0x08,
            Self::ULongString(_) => 0x09,
            Self::SmallBytes(_) => 0x0A,
            Self::Bytes(_) => 0x0B,
            Self::ULongBytes(_) => 0x0C,
            Self::Float(_) => 0x0D,
            Self::Double(_) => 0x0E,
        }
    }

    fn encoded_len(&self) -> usize {
        match self {
            Self::Byte(_) => 1,
            Self::ULong(_) | Self::Long(_) | Self::Float(_) => 4,
            Self::ULongLong(_) | Self::LongLong(_) | Self::Double(_) => 8,
            Self::SmallString(v) => 1 + v.len(),
            Self::String(v) => 2 + v.len(),
            Self::ULongString(v) => 4 + v.len(),
            Self::SmallBytes(v) => 1 + v.len(),
            Self::Bytes(v) => 2 + v.len(),
            Self::ULongBytes(v) => 4 + v.len(),
        }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        match self {
            Self::Byte(v) => out.push(*v),
            Self::ULong(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::Long(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::ULongLong(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::LongLong(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::SmallString(v) => {
                out.push(v.len() as u8);
                out.extend_from_slice(v.as_bytes());
            }
            Self::String(v) => {
                out.extend_from_slice(&(v.len() as u16).to_le_bytes());
                out.extend_from_slice(v.as_bytes());
            }
            Self::ULongString(v) => {
                out.extend_from_slice(&(v.len() as u32).to_le_bytes());
                out.extend_from_slice(v.as_bytes());
            }
            Self::SmallBytes(v) => {
                out.push(v.len() as u8);
                out.extend_from_slice(v);
            }
            Self::Bytes(v) => {
                out.extend_from_slice(&(v.len() as u16).to_le_bytes());
                out.extend_from_slice(v);
            }
            Self::ULongBytes(v) => {
                out.extend_from_slice(&(v.len() as u32).to_le_bytes());
                out.extend_from_slice(v);
            }
            Self::Float(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::Double(v) => out.extend_from_slice(&v.to_le_bytes()),
        }
    }
}

/// A metadata token: identifier, typed value.
#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub id: u16,
    pub value: TokenValue,
}

impl Token {
    pub fn new(id: u16, value: TokenValue) -> Self {
        Self { id, value }
    }

    fn encoded_len(&self) -> usize {
        3 + self.value.encoded_len()
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.to_le_bytes());
        out.push(self.value.type_byte());
        self.value.write_to(out);
    }
}

/// RNTBD resource type wire IDs.
pub mod resource_type {
    pub const CONNECTION: u16 = 0x0000;
    pub const DATABASE_ACCOUNT: u16 = 0x0014;
    pub const DATABASE: u16 = 0x0001;
    pub const DOCUMENT_COLLECTION: u16 = 0x0002;
    pub const DOCUMENT: u16 = 0x0003;
    pub const PARTITION_KEY_RANGE: u16 = 0x0016;
}

/// RNTBD operation type wire IDs.
pub mod operation_type {
    pub const CONNECTION: u16 = 0x0000;
    pub const CREATE: u16 = 0x0001;
    pub const PATCH: u16 = 0x0002;
    pub const READ: u16 = 0x0003;
    pub const READ_FEED: u16 = 0x0004;
    pub const DELETE: u16 = 0x0005;
    pub const REPLACE: u16 = 0x0006;
    pub const SQL_QUERY: u16 = 0x0009;
    pub const QUERY: u16 = 0x000F;
    pub const UPSERT: u16 = 0x0013;
    pub const BATCH: u16 = 0x0025;
}

/// Request metadata token IDs.
pub mod request_token {
    pub const RESOURCE_ID: u16 = 0x0000;
    pub const AUTHORIZATION_TOKEN: u16 = 0x0001;
    pub const PAYLOAD_PRESENT: u16 = 0x0002;
    pub const DATE: u16 = 0x0003;
    pub const PAGE_SIZE: u16 = 0x0004;
    pub const SESSION_TOKEN: u16 = 0x0005;
    pub const CONTINUATION_TOKEN: u16 = 0x0006;
    pub const MATCH: u16 = 0x0008;
    pub const CONSISTENCY_LEVEL: u16 = 0x0010;
    pub const REPLICA_PATH: u16 = 0x0013;
    pub const DATABASE_NAME: u16 = 0x0015;
    pub const COLLECTION_NAME: u16 = 0x0016;
    pub const DOCUMENT_NAME: u16 = 0x0017;
    pub const PARTITION_KEY: u16 = 0x002B;
    pub const PARTITION_KEY_RANGE_ID: u16 = 0x002C;
    pub const COLLECTION_RID: u16 = 0x0035;
    pub const REMAINING_TIME_MS: u16 = 0x0049;
    pub const CLIENT_RETRY_ATTEMPT_COUNT: u16 = 0x004A;
    pub const TRANSPORT_REQUEST_ID: u16 = 0x004D;
    pub const IS_BATCH_ATOMIC: u16 = 0x0073;
    pub const SHOULD_BATCH_CONTINUE_ON_ERROR: u16 = 0x0074;
    pub const IS_BATCH_ORDERED: u16 = 0x0075;
    pub const EFFECTIVE_PARTITION_KEY: u16 = 0x005A;
    pub const SDK_SUPPORTED_CAPABILITIES: u16 = 0x00A2;
}

/// Response metadata token IDs.
pub mod response_token {
    pub const PAYLOAD_PRESENT: u16 = 0x0000;
    pub const LAST_STATE_CHANGE_DATE_TIME: u16 = 0x0002;
    pub const CONTINUATION_TOKEN: u16 = 0x0003;
    pub const ETAG: u16 = 0x0004;
    pub const RETRY_AFTER_MS: u16 = 0x000C;
    pub const ITEM_COUNT: u16 = 0x0014;
    pub const REQUEST_CHARGE: u16 = 0x0015;
    pub const QUORUM_ACKED_LSN: u16 = 0x001A;
    pub const SUB_STATUS: u16 = 0x001C;
    pub const PARTITION_KEY_RANGE_ID: u16 = 0x0021;
    pub const ITEM_LSN: u16 = 0x0032;
    pub const TRANSPORT_REQUEST_ID: u16 = 0x0035;
    pub const SESSION_TOKEN: u16 = 0x003E;
    pub const BACKEND_DURATION_MS: u16 = 0x0051;
}

/// Serializes a request frame.
pub fn encode_request(
    resource_type: u16,
    operation_type: u16,
    activity_id: &[u8; 16],
    metadata: &[Token],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let metadata_len: usize = metadata.iter().map(Token::encoded_len).sum();
    let header_len = (24 + metadata_len) as u32;
    let mut out = Vec::with_capacity(header_len as usize + body.map_or(0, |b| 4 + b.len()));
    out.extend_from_slice(&header_len.to_le_bytes());
    out.extend_from_slice(&resource_type.to_le_bytes());
    out.extend_from_slice(&operation_type.to_le_bytes());
    out.extend_from_slice(activity_id);
    for token in metadata {
        token.write_to(&mut out);
    }
    if let Some(body) = body {
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
    }
    out
}

/// A decoded response: status, metadata tokens, and body bytes.
#[derive(Debug)]
pub struct Response {
    pub status: u32,
    pub activity_id: [u8; 16],
    pub tokens: Vec<Token>,
    pub body: Vec<u8>,
    /// Whether the gateway served this response instead of a backend replica.
    ///
    /// Only set when a caller explicitly opts into gateway fallback; direct
    /// mode reports `false` for every operation it executes itself.
    pub via_gateway: bool,
}

impl Response {
    pub fn token(&self, id: u16) -> Option<&TokenValue> {
        self.tokens.iter().find(|t| t.id == id).map(|t| &t.value)
    }

    pub fn request_charge(&self) -> Option<f64> {
        match self.token(response_token::REQUEST_CHARGE)? {
            TokenValue::Double(v) => Some(*v),
            TokenValue::Float(v) => Some(*v as f64),
            _ => None,
        }
    }

    pub fn etag(&self) -> Option<&str> {
        match self.token(response_token::ETAG)? {
            TokenValue::String(s) | TokenValue::SmallString(s) => Some(s),
            _ => None,
        }
    }

    pub fn session_token(&self) -> Option<&str> {
        match self.token(response_token::SESSION_TOKEN)? {
            TokenValue::String(s) | TokenValue::SmallString(s) => Some(s),
            _ => None,
        }
    }

    pub fn continuation_token(&self) -> Option<&str> {
        match self.token(response_token::CONTINUATION_TOKEN)? {
            TokenValue::String(s) | TokenValue::SmallString(s) => Some(s),
            _ => None,
        }
    }

    pub fn sub_status(&self) -> Option<u32> {
        match self.token(response_token::SUB_STATUS)? {
            TokenValue::ULong(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the `TransportRequestID` the service echoed, used to match a
    /// multiplexed response to the request that is waiting for it.
    pub fn transport_request_id(&self) -> Option<u32> {
        match self.token(response_token::TRANSPORT_REQUEST_ID)? {
            TokenValue::ULong(v) => Some(*v),
            TokenValue::ULongLong(v) => Some(*v as u32),
            _ => None,
        }
    }

    pub fn item_count(&self) -> Option<u32> {
        match self.token(response_token::ITEM_COUNT)? {
            TokenValue::ULong(v) => Some(*v),
            _ => None,
        }
    }
}

/// Decodes only the head section of an RNTBD response frame (status, activity
/// id, tokens). The body, if any, must be read separately by the transport.
pub fn decode_response_head(bytes: &[u8]) -> Result<Response, String> {
    if bytes.len() < 24 {
        return Err(format!("response too short: {} bytes", bytes.len()));
    }
    let total_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    if total_len < 24 || total_len > bytes.len() {
        return Err(format!("invalid response length {total_len}"));
    }
    let status = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let mut activity_id = [0u8; 16];
    activity_id.copy_from_slice(&bytes[8..24]);

    let mut src = &bytes[24..total_len];
    let mut tokens = Vec::new();
    while !src.is_empty() {
        let (token, rest) = read_token(src)?;
        tokens.push(token);
        src = rest;
    }

    Ok(Response {
        status,
        activity_id,
        tokens,
        body: Vec::new(),
        via_gateway: false,
    })
}

/// Decodes a complete RNTBD response frame including an optional body.
pub fn decode_response(bytes: &[u8]) -> Result<Response, String> {
    let mut response = decode_response_head(bytes)?;
    let total_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;

    let payload_present = matches!(
        response
            .tokens
            .iter()
            .find(|t| t.id == response_token::PAYLOAD_PRESENT)
            .map(|t| &t.value),
        Some(TokenValue::Byte(1))
    );
    if payload_present {
        let tail = &bytes[total_len..];
        if tail.len() < 4 {
            return Err("missing body length".into());
        }
        let body_len = u32::from_le_bytes(tail[0..4].try_into().unwrap()) as usize;
        if tail.len() < 4 + body_len {
            return Err("body length exceeds buffer".into());
        }
        response.body = tail[4..4 + body_len].to_vec();
    }
    Ok(response)
}

fn read_u16(src: &[u8]) -> Result<u16, String> {
    src.get(0..2)
        .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| "unexpected end of token stream (u16)".to_string())
}

fn read_token(src: &[u8]) -> Result<(Token, &[u8]), String> {
    let id = read_u16(src)?;
    let type_byte = *src.get(2).ok_or("missing token type")?;
    let mut rest = &src[3..];
    let value = match type_byte {
        0x00 => {
            let v = *rest.first().ok_or("byte")?;
            rest = &rest[1..];
            TokenValue::Byte(v)
        }
        0x02 => {
            let v = u32::from_le_bytes(rest.get(0..4).ok_or("ulong")?.try_into().unwrap());
            rest = &rest[4..];
            TokenValue::ULong(v)
        }
        0x03 => {
            let v = i32::from_le_bytes(rest.get(0..4).ok_or("long")?.try_into().unwrap());
            rest = &rest[4..];
            TokenValue::Long(v)
        }
        0x04 => {
            let v = u64::from_le_bytes(rest.get(0..8).ok_or("ulonglong")?.try_into().unwrap());
            rest = &rest[8..];
            TokenValue::ULongLong(v)
        }
        0x05 => {
            let v = i64::from_le_bytes(rest.get(0..8).ok_or("longlong")?.try_into().unwrap());
            rest = &rest[8..];
            TokenValue::LongLong(v)
        }
        0x07 => {
            let n = *rest.first().ok_or("smallstring len")? as usize;
            let s = rest.get(1..1 + n).ok_or("smallstring")?;
            rest = &rest[1 + n..];
            TokenValue::SmallString(String::from_utf8_lossy(s).into_owned())
        }
        0x08 => {
            let n = read_u16(rest)? as usize;
            let s = rest.get(2..2 + n).ok_or("string")?;
            rest = &rest[2 + n..];
            TokenValue::String(String::from_utf8_lossy(s).into_owned())
        }
        0x09 => {
            let n = u32::from_le_bytes(rest.get(0..4).ok_or("ulongstring len")?.try_into().unwrap())
                as usize;
            let s = rest.get(4..4 + n).ok_or("ulongstring")?;
            rest = &rest[4 + n..];
            TokenValue::ULongString(String::from_utf8_lossy(s).into_owned())
        }
        0x0A => {
            let n = *rest.first().ok_or("smallbytes len")? as usize;
            let b = rest.get(1..1 + n).ok_or("smallbytes")?.to_vec();
            rest = &rest[1 + n..];
            TokenValue::SmallBytes(b)
        }
        0x0B => {
            let n = read_u16(rest)? as usize;
            let b = rest.get(2..2 + n).ok_or("bytes")?.to_vec();
            rest = &rest[2 + n..];
            TokenValue::Bytes(b)
        }
        0x0C => {
            let n = u32::from_le_bytes(rest.get(0..4).ok_or("ulongbytes len")?.try_into().unwrap())
                as usize;
            let b = rest.get(4..4 + n).ok_or("ulongbytes")?.to_vec();
            rest = &rest[4 + n..];
            TokenValue::ULongBytes(b)
        }
        0x0D => {
            let v = f32::from_le_bytes(rest.get(0..4).ok_or("float")?.try_into().unwrap());
            rest = &rest[4..];
            TokenValue::Float(v)
        }
        0x0E => {
            let v = f64::from_le_bytes(rest.get(0..8).ok_or("double")?.try_into().unwrap());
            rest = &rest[8..];
            TokenValue::Double(v)
        }
        other => return Err(format!("unknown token type 0x{other:02X} (id 0x{id:04X})")),
    };
    Ok((Token::new(id, value), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrips_through_encode() {
        let tokens = vec![
            Token::new(
                request_token::DATABASE_NAME,
                TokenValue::String("db".into()),
            ),
            Token::new(request_token::PAYLOAD_PRESENT, TokenValue::Byte(0)),
        ];
        let activity = [7u8; 16];
        let frame = encode_request(
            resource_type::DOCUMENT,
            operation_type::READ,
            &activity,
            &tokens,
            None,
        );
        // header length prefix covers everything; no body
        let header_len = u32::from_le_bytes(frame[0..4].try_into().unwrap()) as usize;
        assert_eq!(header_len, frame.len());
        assert_eq!(&frame[4..6], &resource_type::DOCUMENT.to_le_bytes());
        assert_eq!(&frame[6..8], &operation_type::READ.to_le_bytes());
        assert_eq!(&frame[8..24], &activity);
    }

    #[test]
    fn decodes_synthetic_response() {
        // Build a response with PayloadPresent=1, RequestCharge=1.5, ETag, and a body.
        let mut meta = Vec::new();
        Token::new(response_token::PAYLOAD_PRESENT, TokenValue::Byte(1)).write_to(&mut meta);
        Token::new(response_token::REQUEST_CHARGE, TokenValue::Double(1.5)).write_to(&mut meta);
        Token::new(response_token::ETAG, TokenValue::String("\"abc\"".into())).write_to(&mut meta);
        let total = 24 + meta.len();
        let mut frame = Vec::new();
        frame.extend_from_slice(&(total as u32).to_le_bytes());
        frame.extend_from_slice(&200u32.to_le_bytes());
        frame.extend_from_slice(&[0u8; 16]);
        frame.extend_from_slice(&meta);
        frame.extend_from_slice(&5u32.to_le_bytes());
        frame.extend_from_slice(b"hello");

        let response = decode_response(&frame).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.request_charge(), Some(1.5));
        assert_eq!(response.etag(), Some("\"abc\""));
        assert_eq!(response.body, b"hello");
    }
}

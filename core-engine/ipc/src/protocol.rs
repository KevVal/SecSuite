//! Messages : `{"v":1,"id":n,"action":"…","params":{…}}` → `{"v":1,"id":n,"ok":true,"result":…}` ou
//! `{"v":1,"id":n,"ok":false,"error":{"code":"…","message":"…"}}`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadFrame,
    TooLarge,
    Unauthenticated,
    UnknownAction,
    InvalidParams,
    Denied,
    NotFound,
    Failed,
    Busy,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActionError {
    pub code: ErrorCode,
    pub message: String,
}

impl ActionError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidParams, message)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u64,
    pub id: u64,
    pub action: String,
    #[serde(default)]
    pub params: Map<String, Value>,
}

pub fn parse_request(bytes: &[u8]) -> Result<Request, ActionError> {
    let req: Request = serde_json::from_slice(bytes)
        .map_err(|e| ActionError::new(ErrorCode::BadFrame, format!("requête illisible : {e}")))?;
    if req.v != crate::PROTO {
        return Err(ActionError::new(ErrorCode::BadFrame, format!("version de protocole non gérée : {}", req.v)));
    }
    Ok(req)
}

pub fn ok(id: u64, result: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"v": crate::PROTO, "id": id, "ok": true, "result": result})).unwrap()
}

pub fn err(id: u64, e: &ActionError) -> Vec<u8> {
    serde_json::to_vec(&json!({"v": crate::PROTO, "id": id, "ok": false,
                               "error": {"code": e.code, "message": e.message}})).unwrap()
}

pub fn request(id: u64, action: &str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"v": crate::PROTO, "id": id, "action": action, "params": params})).unwrap()
}

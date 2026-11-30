//! Разовый обмен опросчика с зарегистрированной линией через действующую сессию.
use crate::fleet::{Denied, Fleet};
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use gateway_protocol::modbus::{tcp_reply, Read, MAX_TCP};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

pub struct Operation {
    pub id: Uuid,
    pub kind: &'static str,
    pub body: Value,
    pub response: oneshot::Sender<Value>,
}
async fn request(
    tx: &mpsc::Sender<Operation>,
    kind: &'static str,
    body: Value,
) -> Result<Value, Denied> {
    let (send, recv) = oneshot::channel();
    let id = Uuid::new_v4();
    tx.try_send(Operation {
        id,
        kind,
        body,
        response: send,
    })
    .map_err(|_| Denied(409, "device_busy"))?;
    let reply = tokio::time::timeout(Duration::from_secs(5), recv)
        .await
        .map_err(|_| Denied(504, "reply_timeout"))?
        .map_err(|_| Denied(503, "session_closed"))?;
    if reply["type"] == "error" {
        return Err(Denied(409, "port_unavailable"));
    }
    Ok(reply)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exchange {
    data_b64: String,
}
pub async fn exchange(
    State(f): State<Arc<Fleet>>,
    Path((id, port)): Path<(Uuid, String)>,
    h: HeaderMap,
    Json(input): Json<Exchange>,
) -> Result<Response, Denied> {
    f.authorize(
        &h,
        id,
        if port == "rs485" {
            "gateway.meter.read"
        } else {
            "gateway.serial.exchange"
        },
    )?;
    let data = STANDARD
        .decode(&input.data_b64)
        .map_err(|_| Denied(422, "invalid_base64"))?;
    let (wire, request_meta, profile) = match port.as_str() {
        "rs485" => {
            let (tid, read) =
                Read::from_tcp(&data).map_err(|_| Denied(422, "invalid_read_request"))?;
            if read.unit != 1 {
                return Err(Denied(403, "unit_not_permitted"));
            }
            (read.rtu().to_vec(), Some((tid, read)), "modbus.read")
        }
        "rs232" if !data.is_empty() && data.len() <= 256 => (data, None, "rs232.idle"),
        _ => return Err(Denied(422, "unsupported_port_or_size")),
    };
    let tx = f
        .sessions
        .lock()
        .unwrap()
        .get(&id)
        .map(|s| s.work.clone())
        .ok_or(Denied(503, "offline"))?;
    let channel = Uuid::new_v4().to_string();
    let opened = request(
        &tx,
        "serial.open",
        json!({"port_id":port,"mode":"exchange","channel_id":channel,"lease_ms":8000}),
    )
    .await?;
    if opened["type"] != "serial.opened" || opened["body"]["channel_id"] != channel {
        return Err(Denied(502, "invalid_channel"));
    }
    let reply = request(
        &tx,
        "serial.exchange",
        json!({"channel_id":channel,"seq":0,"profile_id":profile,"data_b64":STANDARD.encode(wire)}),
    )
    .await;
    let _ = request(&tx, "serial.close", json!({"channel_id":channel})).await;
    let r = reply?;
    if r["type"] != "serial.result"
        || r["body"]["channel_id"] != channel
        || r["body"]["status"] != "ok"
    {
        return Err(Denied(502, "unknown_outcome"));
    }
    let bytes = STANDARD
        .decode(r["body"]["data_b64"].as_str().unwrap_or(""))
        .map_err(|_| Denied(502, "invalid_serial_reply"))?;
    let response = if let Some((tid, req)) = request_meta {
        let verified = req
            .reply(&bytes)
            .map_err(|_| Denied(502, "invalid_rtu_reply"))?;
        let mut out = [0; MAX_TCP];
        let n = tcp_reply(tid, verified, &mut out).map_err(|_| Denied(502, "invalid_mbap"))?;
        out[..n].to_vec()
    } else {
        bytes
    };
    Ok(Json(json!({"data_b64":STANDARD.encode(response)})).into_response())
}

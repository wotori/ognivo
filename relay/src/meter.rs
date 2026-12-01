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
    let tx = {
        let sessions = f.sessions.lock().unwrap();
        let session = sessions.get(&id).ok_or(Denied(503, "offline"))?;
        if !f.owns(id, session.generation)? {
            return Err(Denied(503, "offline"));
        }
        session.work.clone()
    };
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

pub async fn stream(
    State(f): State<Arc<Fleet>>,
    Path((id, port)): Path<(Uuid, String)>,
    headers: HeaderMap,
    upgrade: axum::extract::WebSocketUpgrade,
) -> Result<Response, Denied> {
    let claims = f.authorize(&headers, id, "gateway.serial.raw")?;
    if !matches!(port.as_str(), "rs232" | "rs485") {
        return Err(Denied(422, "unknown_port"));
    }
    let (tx, mut samples, chunk_bytes) = {
        let sessions = f.sessions.lock().unwrap();
        let s = sessions.get(&id).ok_or(Denied(503, "offline"))?;
        if !f.owns(id, s.generation)? {
            return Err(Denied(503, "offline"));
        }
        (s.work.clone(), s.samples.subscribe(), s.serial_chunk_bytes)
    };
    let channel = Uuid::new_v4().to_string();
    let ttl = (claims.exp - time::OffsetDateTime::now_utc().unix_timestamp()).clamp(0, 60) as u64;
    if ttl < 1 {
        return Err(Denied(401, "token_expired"));
    }
    let opened = request(
        &tx,
        "serial.open",
        json!({"port_id":port,"mode":"raw","channel_id":channel,"lease_ms":ttl*1000}),
    )
    .await?;
    if opened["type"] != "serial.opened" || opened["body"]["channel_id"] != channel {
        return Err(Denied(502, "invalid_channel"));
    }
    let limit = tokio::time::Instant::now() + Duration::from_secs(ttl);
    Ok(upgrade.max_frame_size(chunk_bytes).max_message_size(chunk_bytes).on_upgrade(move|mut socket|async move{
        use axum::extract::ws::Message;
        let (mut incoming,mut outgoing)=(0u64,0u64);
        loop{tokio::select!{
            _=tokio::time::sleep_until(limit)=>break,
            message=socket.recv()=>match message{
                Some(Ok(Message::Binary(bytes))) if !bytes.is_empty() && bytes.len()<=chunk_bytes=>{
                    let sent=request(&tx,"serial.data",json!({"channel_id":channel,"seq":outgoing,"data_b64":STANDARD.encode(&bytes)})).await;
                    if !sent.is_ok_and(|m|m["type"]=="serial.result"&&m["body"]["status"]=="ok"&&m["body"]["channel_id"]==channel){break;}
                    outgoing+=1;
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_)))=>continue,
                _=>break,
            },
            sample=samples.recv()=>{
                let Ok(row)=sample else{break};
                if row["channel_id"]!=channel{continue;}
                if row["seq"].as_u64()!=Some(incoming){break;}
                let Ok(data)=STANDARD.decode(row["data_b64"].as_str().unwrap_or(""))else{break};
                if data.is_empty()||data.len()>chunk_bytes{break;}
                if !matches!(tokio::time::timeout(Duration::from_secs(3),socket.send(Message::Binary(data.into()))).await,Ok(Ok(()))){break;}
                incoming+=1;
            }
        }}
        let _=request(&tx,"serial.close",json!({"channel_id":channel})).await;
    }))
}

//! Серверные привязки линий для опросчика METEOR.
use super::{private_json, Denied, Fleet, Reply, Shared};
use crate::{meter, Error};
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use gateway_protocol::{modbus::Read, wss::Port};
use serde::Deserialize;
use serde_json::json;
use std::collections::{hash_map::Entry, HashMap};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    organization: String,
    device_imei: String,
    custom_id: String,
    #[serde(default)]
    is_server_mode: bool,
    device_id: Uuid,
    port: Port,
    unit_id: Option<u8>,
}

#[derive(Eq, Hash, PartialEq)]
pub(super) struct Route {
    organization: String,
    device_imei: String,
    custom_id: String,
    is_server_mode: bool,
}

pub(super) struct Line {
    device: Uuid,
    port: Port,
    unit: Option<u8>,
}

pub(super) type Lines = HashMap<Route, Line>;

fn valid_id(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        && !matches!(value, "." | "..")
}

pub(super) fn load(
    bindings: Vec<Binding>,
    devices: &HashMap<Uuid, (String, String)>,
) -> Result<Lines, Error> {
    let mut lines = HashMap::new();
    for binding in bindings {
        if !valid_id(&binding.device_imei, 32) || !valid_id(&binding.custom_id, 64) {
            return Err("invalid METEOR route identity".into());
        }
        if devices
            .get(&binding.device_id)
            .is_none_or(|(organization, _)| *organization != binding.organization)
        {
            return Err("METEOR line is outside the registered organization".into());
        }
        if !matches!(
            (binding.port, binding.unit_id),
            (Port::Rs232, None) | (Port::Rs485, Some(1..=247))
        ) {
            return Err("invalid METEOR port or Unit ID".into());
        }
        let key = Route {
            organization: binding.organization,
            device_imei: binding.device_imei,
            custom_id: binding.custom_id,
            is_server_mode: binding.is_server_mode,
        };
        let Entry::Vacant(slot) = lines.entry(key) else {
            return Err("duplicate METEOR line route".into());
        };
        slot.insert(Line {
            device: binding.device_id,
            port: binding.port,
            unit: binding.unit_id,
        });
    }
    Ok(lines)
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/v1/meteor/lines/{imei}/{line}", get(status))
        .route(
            "/api/v1/meteor/lines/{imei}/{line}/exchange",
            post(exchange),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mode {
    #[serde(default)]
    is_server_mode: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedLine {
    gateway_id: Uuid,
    port: Port,
    unit_id: Option<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    data_b64: String,
    expected_line: Option<ExpectedLine>,
}

fn authorize<'a>(
    fleet: &'a Fleet,
    headers: &HeaderMap,
    route: (String, String),
    mode: Mode,
) -> Result<&'a Line, Denied> {
    let claims = fleet.authenticated(headers)?;
    let (device_imei, custom_id) = route;
    let key = Route {
        organization: claims.organization.clone(),
        device_imei,
        custom_id,
        is_server_mode: mode.is_server_mode,
    };
    let line = fleet
        .meteor_lines
        .get(&key)
        .ok_or(Denied(404, "unknown_meteor_line"))?;
    let scope = match line.port {
        Port::Rs232 => "gateway.meteor.serial.exchange",
        Port::Rs485 => "gateway.meteor.modbus.read",
    };
    if !claims.has_scope(scope) {
        return Err(Denied(403, "insufficient_scope"));
    }
    Ok(line)
}

async fn status(
    State(f): State<Shared>,
    Path(route): Path<(String, String)>,
    Query(mode): Query<Mode>,
    headers: HeaderMap,
) -> Reply {
    let line = authorize(&f, &headers, route, mode)?;
    let gateway = f.status(line.device)?;
    let port = meter::port_name(line.port);
    Ok(private_json(json!({
        "gateway_id": line.device, "gateway_link": gateway["link"], "gateway_observed_at": gateway["observed_at"],
        "port": port, "port_state": gateway["ports"][port]["state"], "unit_id": line.unit,
    })))
}

async fn exchange(
    State(f): State<Shared>,
    Path(route): Path<(String, String)>,
    Query(mode): Query<Mode>,
    headers: HeaderMap,
    Json(input): Json<Exchange>,
) -> Reply {
    let line = authorize(&f, &headers, route, mode)?;
    if input.expected_line.is_some_and(|expected| {
        (expected.gateway_id, expected.port, expected.unit_id)
            != (line.device, line.port, line.unit)
    }) {
        return Err(Denied(412, "meteor_line_changed"));
    }
    let wire = meter::decode(&input.data_b64)?;
    let request = match (line.port, line.unit) {
        (Port::Rs485, Some(unit)) => {
            let request = Read::from_rtu(&wire).map_err(|_| Denied(422, "invalid_read_request"))?;
            if request.unit != unit {
                return Err(Denied(403, "unit_not_permitted"));
            }
            Some(request)
        }
        (Port::Rs232, None) if (1..=256).contains(&wire.len()) => None,
        _ => return Err(Denied(422, "unsupported_port_or_size")),
    };
    let result = meter::wire_exchange(&f, line.device, line.port, &wire).await?;
    let Some(response) = result else {
        return Ok(private_json(
            json!({"outcome": "unknown_outcome", "data_b64": null}),
        ));
    };
    if let Some(request) = request {
        request
            .reply(&response)
            .map_err(|_| Denied(502, "invalid_rtu_reply"))?;
    }
    Ok(private_json(
        json!({"outcome": "reply", "data_b64": STANDARD.encode(response)}),
    ))
}

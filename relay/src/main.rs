mod fleet;
mod meter;
use futures_util::{SinkExt, StreamExt};
use gateway_protocol::wss::{self, MAX_MESSAGE_BYTES as MAX, SUBPROTOCOL};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    io::{self, BufReader},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    time::{interval, timeout, Instant},
};
use tokio_rustls::{
    rustls::{self, RootCertStore, ServerConfig},
    TlsAcceptor,
};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        protocol::WebSocketConfig,
        Message,
    },
};
use uuid::Uuid;
use x509_parser::prelude::*;
type Error = Box<dyn std::error::Error + Send + Sync>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    device_id: Uuid,
    serial: String,
    #[serde(default = "bench_org")]
    organization: String,
}
fn bench_org() -> String {
    "bench".into()
}
struct Session {
    generation: Uuid,
    stop: watch::Sender<bool>,
    work: tokio::sync::mpsc::Sender<meter::Operation>,
    samples: tokio::sync::broadcast::Sender<Value>,
}
type Sessions = Arc<Mutex<HashMap<Uuid, Session>>>;

fn identity(der: &[u8]) -> Result<Uuid, Error> {
    let (_, cert) = X509Certificate::from_der(der)?;
    let san = cert
        .subject_alternative_name()?
        .ok_or("missing device SAN")?;
    let mut ids = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => uri.strip_prefix("urn:uuid:"),
            _ => None,
        });
    let id = ids.next().ok_or("missing device UUID")?.parse()?;
    if ids.next().is_some() {
        return Err("ambiguous device identity".into());
    }
    Ok(id)
}

fn read_certs(path: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, Error> {
    Ok(
        rustls_pemfile::certs(&mut BufReader::new(fs::File::open(path)?))
            .collect::<Result<_, _>>()?,
    )
}

fn tls(cert: &str, key: &str, ca: &str) -> Result<TlsAcceptor, Error> {
    let mut roots = RootCertStore::empty();
    for cert in read_certs(ca)? {
        roots.add(cert)?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(fs::File::open(key)?))?
        .ok_or("missing TLS key")?;
    Ok(Arc::new(
        ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(read_certs(cert)?, key)?,
    )
    .into())
}

#[derive(Deserialize)]
struct Hello {
    v: u8,
    #[serde(rename = "type")]
    kind: String,
    id: String,
    body: HelloBody,
}
#[derive(Deserialize)]
struct HelloBody {
    device_id: Uuid,
    serial: String,
    model: String,
    fw_version: String,
    hw_revision: String,
    boot_id: Uuid,
    supported_versions: Vec<u8>,
    ports: Vec<String>,
    capabilities: Vec<String>,
    config_revision: u32,
}
fn validate_hello(text: &str, id: Uuid, serial: &str) -> Result<(Uuid, HelloBody), Error> {
    let hello: Hello = serde_json::from_str(text)?;
    let b = &hello.body;
    if !wss::valid_envelope(hello.v, &hello.kind, &hello.id)
        || hello.kind != "hello"
        || b.device_id != id
        || b.serial != serial
        || b.model != gateway_protocol::MODEL
        || !b.supported_versions.contains(&wss::VERSION)
        || b.fw_version.is_empty()
        || b.hw_revision.is_empty()
        || b.boot_id.is_nil()
        || !b
            .ports
            .iter()
            .all(|p| matches!(p.as_str(), "rs232" | "rs485"))
        || b.ports.iter().collect::<HashSet<_>>().len() != b.ports.len()
        || b.capabilities.len() > 32
    {
        return Err("invalid hello".into());
    }
    Ok((hello.id.parse()?, hello.body))
}
#[allow(clippy::result_large_err)]
fn upgrade(req: &Request, mut res: Response) -> Result<Response, ErrorResponse> {
    let protocol = req
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok());
    if req.uri().path() != "/device/v1/connect" || protocol != Some(SUBPROTOCOL) {
        return Err(Response::builder()
            .status(400)
            .body(Some("invalid endpoint or protocol".into()))
            .unwrap());
    }
    res.headers_mut()
        .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
    Ok(res)
}

async fn serve(
    sock: TcpStream,
    tls: TlsAcceptor,
    registry: Arc<HashMap<Uuid, String>>,
    sessions: Sessions,
    fleet: Option<Arc<fleet::Fleet>>,
) -> Result<(), Error> {
    let stream = timeout(Duration::from_secs(8), tls.accept(sock)).await??;
    let certs = stream
        .get_ref()
        .1
        .peer_certificates()
        .ok_or("client certificate required")?;
    let id = identity(certs.first().ok_or("certificate required")?.as_ref())?;
    let serial = registry.get(&id).ok_or("unknown device")?;
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX))
        .max_frame_size(Some(MAX));
    let mut ws = timeout(
        Duration::from_secs(5),
        accept_hdr_async_with_config(stream, upgrade, Some(cfg)),
    )
    .await??;
    let hello = timeout(Duration::from_secs(5), ws.next())
        .await?
        .ok_or("missing hello")??;
    let Message::Text(text) = hello else {
        return Err("expected hello".into());
    };
    let (request, info) = validate_hello(&text, id, serial)?;
    let revision = info.config_revision;
    let generation = Uuid::new_v4();
    let welcome = json!({"v":wss::VERSION,"type":"welcome","id":Uuid::new_v4(),"reply_to":request,"session_id":generation,"body":{
        "telemetry":fleet.is_some(),"selected_version":wss::VERSION,"heartbeat_interval_s":20,"max_message_bytes":MAX,
        "max_data_chunk_bytes":wss::MAX_CHUNK_BYTES,"max_open_channels":wss::MAX_OPEN_CHANNELS,"desired_config_revision":revision}});
    let (samples, _) = tokio::sync::broadcast::channel(32);
    let (work, mut requests) = tokio::sync::mpsc::channel::<meter::Operation>(8);
    let mut waiting: HashMap<Uuid, tokio::sync::oneshot::Sender<Value>> = HashMap::new();
    let (stop, mut stopped) = watch::channel(false);
    if let Some(old) = sessions.lock().unwrap().insert(
        id,
        Session {
            generation,
            stop,
            work,
            samples: samples.clone(),
        },
    ) {
        let _ = old.stop.send(true);
    }
    let result:Result<(),Error>=async{
        timeout(Duration::from_secs(5),ws.send(Message::text(welcome.to_string()))).await??;
        eprintln!("online {id} {generation}");
        let mut last=Instant::now();
        let mut tick=interval(Duration::from_secs(20));
        loop{tokio::select!{biased;
            _=stopped.changed()=>break,
            _=tick.tick()=>{if last.elapsed()>=Duration::from_secs(60){return Err("heartbeat timeout".into());}},
            Some(op)=requests.recv()=>{
                waiting.retain(|_,tx|!tx.is_closed());
                if op.response.is_closed()||waiting.len()>=8{continue;}
                let m=json!({"v":1,"type":op.kind,"id":op.id,"session_id":generation,"body":op.body});
                timeout(Duration::from_secs(3),ws.send(Message::text(m.to_string()))).await??;
                waiting.insert(op.id,op.response);
            }
            message=ws.next()=>{
                match message.transpose()?{
                    None|Some(Message::Close(_))=>break,
                    Some(Message::Ping(_) | Message::Pong(_))=>continue,
                    Some(Message::Text(txt))=>{
                        let msg:Value=serde_json::from_str(&txt)?;
                        let version=msg["v"].as_u64().and_then(|v|u8::try_from(v).ok()).unwrap_or_default();
                        if !wss::valid_envelope(version,msg["type"].as_str().unwrap_or_default(),msg["id"].as_str().unwrap_or_default()) ||
                           msg["session_id"].as_str().and_then(|s|Uuid::parse_str(s).ok())!=Some(generation) {return Err("invalid session envelope".into());}
                        let response={let owners=sessions.lock().unwrap();
                        if owners.get(&id).is_none_or(|s|s.generation!=generation){return Err("superseded session".into());}
                        match msg["type"].as_str() {
                            Some("heartbeat"|"status")=>{last=Instant::now();
                                let ack=json!({"v":1,"type":"status","id":Uuid::new_v4(),"session_id":generation,"reply_to":msg["id"],"body":{"online":true}});
                                let mut messages=vec![ack];
                                if let Some(f)=&fleet{
                                    if let Some(update)=msg["body"].get("firmware_job"){f.reconcile_ota(id,update)?;}
                                    if let Some(status)=msg["body"].get("status"){
                                        if status["device_id"]!=id.to_string() || status["serial"]!=*serial {return Err("status identity mismatch".into());}
                                        f.observe(id,status,msg["body"].get("config"))?;
                                    }
                                    if let Some(mut cmd)=f.next(id)?{cmd["session_id"]=json!(generation);messages.push(cmd);}
                                }
                                messages
                            }
                            Some("serial.data")=>{let _=samples.send(msg["body"].clone());vec![]},
                            Some("serial.opened"|"serial.result"|"serial.closed"|"error")=>{
                                if let Some(k)=msg["reply_to"].as_str().and_then(|s|Uuid::parse_str(s).ok()){
                                    if let Some(tx)=waiting.remove(&k){let _=tx.send(msg.clone());}
                                }
                                vec![]
                            }
                            Some("telemetry.batch")=>{
                                let f=fleet.as_ref().ok_or("telemetry not negotiated")?;let ids=f.store_batch(id,&msg["body"])?;
                                vec![json!({"v":1,"type":"telemetry.ack","id":Uuid::new_v4(),"session_id":generation,"reply_to":msg["id"],"body":{"record_ids":ids}})]
                            }
                            Some("job.result")=>{if let Some(f)=&fleet{f.result(id,&msg)?;}vec![]},
                            _=>return Err("unsupported operation".into()),
                        }};
                        for m in response{timeout(Duration::from_secs(5),ws.send(Message::text(m.to_string()))).await??;}
                    }
                    _=>return Err("unsupported data".into())
                }
            }
        }}
        Ok(())
    }.await;
    let mut map = sessions.lock().unwrap();
    if map.get(&id).is_some_and(|s| s.generation == generation) {
        map.remove(&id);
        if let Some(f) = fleet {
            f.offline(id)?;
        }
    }
    result
}
#[tokio::main]
async fn main() -> Result<(), Error> {
    let args: Vec<String> = env::args().collect();
    let [_, listen, cert, key, ca, registry] = args.as_slice() else {
        return Err("usage: ognivo-relay LISTEN CERT KEY DEVICE_CA REGISTRY.json".into());
    };
    let mut devices = HashMap::new();
    let units = serde_json::from_reader::<_, Vec<Registration>>(fs::File::open(registry)?)?;
    for r in &units {
        if devices.insert(r.device_id, r.serial.clone()).is_some() {
            return Err("duplicate device".into());
        }
    }
    let registry = Arc::new(devices);
    let sessions = Sessions::default();
    let tls = tls(cert, key, ca)?;
    let fleet = match env::var("OGNIVO_FLEET_CONFIG") {
        Ok(path) => Some(fleet::start(&path, cert, key, &units, sessions.clone()).await?),
        Err(_) => None,
    };
    let listener = TcpListener::bind(listen).await?;
    let limit = Arc::new(tokio::sync::Semaphore::new(64));
    eprintln!("listening {}", listener.local_addr()?);
    loop {
        let permit = limit
            .clone()
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let (socket, _) = listener.accept().await?;
        let fleet = fleet.clone();
        let (tls, reg, sessions) = (tls.clone(), registry.clone(), sessions.clone());
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = serve(socket, tls, reg, sessions, fleet).await {
                eprintln!("session ended: {e}");
            }
        });
    }
}

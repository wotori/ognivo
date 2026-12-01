mod console;
mod fleet;
mod meter;
mod registry;
mod time_bootstrap;
mod web_session;
use futures_util::{SinkExt, StreamExt};
use gateway_protocol::wss::{self, report::CredentialMode, MAX_MESSAGE_BYTES as MAX, SUBPROTOCOL};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    env, fs,
    io::{self, BufReader},
    net::{IpAddr, SocketAddr},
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
    server::TlsStream,
    TlsAcceptor,
};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        protocol::WebSocketConfig,
        Message,
    },
    WebSocketStream,
};
use uuid::Uuid;
type Error = Box<dyn std::error::Error + Send + Sync>;
struct Session {
    generation: Uuid,
    fingerprint: registry::Fingerprint,
    peer: IpAddr,
    ingress: registry::Ingress,
    serial_chunk_bytes: usize,
    stop: watch::Sender<bool>,
    work: tokio::sync::mpsc::Sender<meter::Operation>,
    samples: tokio::sync::broadcast::Sender<meter::StreamEvent>,
    download: Option<fleet::DownloadGrant>,
    access: SessionAccess,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionAccess {
    AwaitingHeartbeat,
    RotationTrial,
    Operational,
}

impl Session {
    fn allows_operations(&self) -> bool {
        self.access == SessionAccess::Operational
    }

    fn observe_heartbeat(&mut self, mode: Option<CredentialMode>) -> Result<(), &'static str> {
        let trial = mode == Some(CredentialMode::Trial);
        if self.allows_operations() && trial {
            return Err("operational WSS session declared a credential trial");
        }
        if self.access == SessionAccess::AwaitingHeartbeat {
            self.access = if trial {
                SessionAccess::RotationTrial
            } else {
                SessionAccess::Operational
            };
        }
        Ok(())
    }
}
type Sessions = Arc<Mutex<HashMap<Uuid, Session>>>;
type Registry = Arc<Mutex<registry::Registry>>;
type ClientTrust = Arc<dyn rustls::server::danger::ClientCertVerifier>;

fn read_certs(path: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, Error> {
    Ok(
        rustls_pemfile::certs(&mut BufReader::new(fs::File::open(path)?))
            .collect::<Result<_, _>>()?,
    )
}

fn client_trust(ca: &str) -> Result<ClientTrust, Error> {
    let mut roots = RootCertStore::empty();
    for cert in read_certs(ca)? {
        roots.add(cert)?;
    }
    Ok(rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()?)
}

fn tls(cert: &str, key: &str, verifier: ClientTrust) -> Result<TlsAcceptor, Error> {
    let key = rustls_pemfile::private_key(&mut BufReader::new(fs::File::open(key)?))?
        .ok_or("missing TLS key")?;
    Ok(Arc::new(
        ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(read_certs(cert)?, key)?,
    )
    .into())
}

fn validate_hello(text: &str, id: Uuid, serial: &str) -> Result<(Uuid, wss::Hello), Error> {
    let envelope =
        wss::Frame::decode(text.as_bytes(), MAX).map_err(|_| "invalid hello envelope")?;
    let hello = envelope.hello().map_err(|_| "invalid hello")?;
    if hello.device_id.parse::<Uuid>()? != id
        || hello.serial != serial
        || hello.boot_id.parse::<Uuid>()?.is_nil()
    {
        return Err("hello does not match device identity".into());
    }
    Ok((envelope.id.parse()?, hello))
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

async fn send_until_stopped(
    ws: &mut WebSocketStream<TlsStream<TcpStream>>,
    stopped: &mut watch::Receiver<bool>,
    text: String,
    seconds: u64,
) -> Result<(), Error> {
    tokio::select! {
        biased;
        _ = stopped.changed() => Err("session stopped".into()),
        result = timeout(Duration::from_secs(seconds), ws.send(Message::text(text))) => {
            result??;
            Ok(())
        }
    }
}

async fn serve(
    sock: TcpStream,
    tls: TlsAcceptor,
    registry: Registry,
    sessions: Sessions,
    fleet: Option<Arc<fleet::Fleet>>,
    ingress: registry::Ingress,
) -> Result<(), Error> {
    let peer = sock.peer_addr()?.ip();
    let stream = timeout(Duration::from_secs(8), tls.accept(sock)).await??;
    let certs = stream
        .get_ref()
        .1
        .peer_certificates()
        .ok_or("client certificate required")?;
    let (id, fingerprint) = registry::peer(certs.first().ok_or("certificate required")?.as_ref())?;
    let serial = registry
        .lock()
        .unwrap()
        .authorize_ingress(id, &fingerprint, ingress, peer)?
        .to_owned();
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
    let (request, info) = validate_hello(&text, id, &serial)?;
    let vpn = ingress == registry::Ingress::RouterVpn;
    if info
        .capabilities
        .iter()
        .any(|cap| cap == wss::CAP_ROUTER_VPN)
        != vpn
    {
        return Err("device and relay transport policies differ".into());
    }
    let revision = info.config_revision;
    let durable_jobs = info
        .capabilities
        .iter()
        .any(|cap| cap == wss::CAP_DURABLE_JOBS);
    let connection_wake = info
        .capabilities
        .iter()
        .any(|cap| cap == wss::CAP_CONNECTION_WAKE);
    let ota_rebind = durable_jobs
        && info
            .capabilities
            .iter()
            .any(|cap| cap == wss::CAP_OTA_DOWNLOAD_REBIND);
    let ota_applied_sha256 = info
        .capabilities
        .iter()
        .any(|cap| cap == wss::CAP_OTA_APPLIED_SHA256);
    let config_trial_report = info
        .capabilities
        .iter()
        .any(|cap| cap == wss::CAP_CONFIG_TRIAL_REPORT);
    let mut resume_jobs = durable_jobs;
    let generation = Uuid::new_v4();
    let serial_chunk_bytes = info
        .serial_chunk_bytes
        .map_or(wss::MAX_CHUNK_BYTES, usize::from);
    let negotiated = wss::Welcome {
        selected_version: wss::VERSION,
        heartbeat_interval_s: 20,
        max_message_bytes: MAX,
        max_data_chunk_bytes: serial_chunk_bytes,
        max_open_channels: wss::MAX_OPEN_CHANNELS,
        desired_config_revision: revision,
        telemetry: fleet.is_some(),
        router_vpn: vpn,
        serial_interruptions: true,
    };
    let session_id = generation.to_string();
    let welcome = wss::encode(
        "welcome",
        &Uuid::new_v4().to_string(),
        Some(&session_id),
        Some(&request.to_string()),
        negotiated,
        MAX,
    )
    .map_err(|_| "encode welcome")?;
    let welcome = String::from_utf8(welcome)?;
    let (samples, _) = tokio::sync::broadcast::channel(32);
    let (work, mut requests) = tokio::sync::mpsc::channel::<meter::Operation>(8);
    let mut waiting: HashMap<Uuid, tokio::sync::oneshot::Sender<Value>> = HashMap::new();
    let (stop, mut stopped) = watch::channel(false);
    {
        // Credential reload takes these locks in the same order. Recheck after
        // the asynchronous hello so a revoked handshake cannot become active.
        let registry = registry.lock().unwrap();
        registry.authorize_ingress(id, &fingerprint, ingress, peer)?;
        let mut sessions = sessions.lock().unwrap();
        let access = if let Some(fleet) = &fleet {
            if fleet.claim(id, generation, &fingerprint)? {
                SessionAccess::RotationTrial
            } else {
                SessionAccess::AwaitingHeartbeat
            }
        } else {
            SessionAccess::Operational
        };
        if let Some(old) = sessions.insert(
            id,
            Session {
                generation,
                fingerprint,
                peer,
                ingress,
                serial_chunk_bytes,
                stop,
                work,
                samples: samples.clone(),
                download: None,
                access,
            },
        ) {
            let _ = old.stop.send(true);
        }
    }
    let result:Result<(),Error>=async{
        if let Some(fleet) = &fleet { fleet.require_owner(id, generation)?; }
        send_until_stopped(&mut ws, &mut stopped, welcome, 5).await?;
        eprintln!("online {id} {generation}");
        let mut last=Instant::now();
        let mut tick=interval(Duration::from_secs(if fleet.is_some() {1} else {20}));
        loop{tokio::select!{biased;
            _=stopped.changed()=>break,
            _=tick.tick()=>{
                if last.elapsed()>=Duration::from_secs(60){return Err("heartbeat timeout".into());}
                if let Some(fleet)=&fleet{fleet.require_owner(id,generation)?;}
            },
            Some(op)=requests.recv()=>{
                waiting.retain(|_,tx|!tx.is_closed());
                if op.response.is_closed()||waiting.len()>=8{continue;}
                if !sessions.lock().unwrap().get(&id)
                    .is_some_and(|s|s.generation==generation&&s.allows_operations()){continue;}
                if let Some(fleet)=&fleet{fleet.require_owner(id,generation)?;}
                let m=json!({"v":1,"type":op.kind,"id":op.id,"session_id":generation,"body":op.body});
                send_until_stopped(&mut ws, &mut stopped, m.to_string(), 3).await?;
                waiting.insert(op.id,op.response);
            }
            message=ws.next()=>{
                match message.transpose()?{
                    None|Some(Message::Close(_))=>break,
                    Some(Message::Ping(_) | Message::Pong(_))=>continue,
                    Some(Message::Text(txt))=>{
                        let frame=wss::Frame::decode(txt.as_bytes(),MAX).map_err(|_|"invalid session envelope")?;
                        frame.in_session(&session_id).map_err(|_|"invalid session id")?;
                        if let Some(fleet)=&fleet{fleet.require_owner(id,generation)?;}
                        let response={let mut owners=sessions.lock().unwrap();
                        let owner = owners.get_mut(&id).filter(|s|s.generation==generation).ok_or("superseded session")?;
                        match frame.kind {
                            "heartbeat"|"status"=>{
                                let heartbeat=frame.heartbeat::<Value>().map_err(|_|"invalid heartbeat")?;
                                owner.observe_heartbeat(heartbeat.credential_mode)?;
                                last=Instant::now();
                                let ack=json!({"v":1,"type":"status","id":Uuid::new_v4(),"session_id":generation,"reply_to":frame.id,"body":{"online":true}});
                                let mut messages=vec![ack];
                                match (&fleet, owner.access) {
                                    (Some(f), SessionAccess::RotationTrial) => {
                                        f.touch_rotation_trial(id,generation)?;
                                    }
                                    (Some(f), SessionAccess::Operational) => {
                                        if let Some(update)=heartbeat.firmware_job{f.reconcile_ota(id,generation,update,ota_applied_sha256)?;}
                                        if let Some(status)=heartbeat.status{
                                            if status.device_id!=id.to_string() || status.serial!=serial {return Err("status identity mismatch".into());}
                                            f.observe(id,generation,status,heartbeat.config)?;
                                        }
                                        if resume_jobs {
                                            f.resume_unanswered(id,generation,ota_rebind)?;
                                            resume_jobs = false;
                                        }
                                        if let Some(mut delivery)=f.next(id,generation,durable_jobs,ota_rebind,connection_wake)?{
                                            if delivery.message["type"]=="ota.start"{owner.download=delivery.download;}
                                            delivery.message["session_id"]=json!(generation);
                                            messages.push(delivery.message);
                                        }
                                        f.touch(id,generation, heartbeat.credential_mode == Some(CredentialMode::Active))?;
                                    }
                                    _ => {}
                                }
                                messages
                            }
                            _ if !owner.allows_operations()=>vec![],
                            "serial.data"=>{
                                frame.validate_relay_input(serial_chunk_bytes).map_err(|_|"invalid serial data")?;
                                let _=samples.send(meter::StreamEvent::Data(serde_json::from_str(frame.body.get())?));
                                vec![]
                            },
                            "serial.interrupted"=>{
                                frame.validate_relay_input(serial_chunk_bytes).map_err(|_|"invalid serial interruption")?;
                                let channel: wss::serial::Channel<'_>=serde_json::from_str(frame.body.get())?;
                                let _=samples.send(meter::StreamEvent::Interrupted(Uuid::parse_str(channel.channel_id)?));
                                vec![]
                            },
                            "serial.opened"|"serial.result"|"serial.closed"|"error"=>{
                                frame.validate_relay_input(serial_chunk_bytes).map_err(|_|"invalid serial result")?;
                                if let Some(k)=frame.reply_to.and_then(|s|Uuid::parse_str(s).ok()){
                                    if let Some(tx)=waiting.remove(&k){let _=tx.send(serde_json::from_str(&txt)?);}
                                }
                                vec![]
                            }
                            "telemetry.batch"=>{
                                frame.validate_relay_input(serial_chunk_bytes).map_err(|_|"invalid telemetry")?;
                                let f=fleet.as_ref().ok_or("telemetry not negotiated")?;
                                let ids=f.store_batch(id,generation,&serde_json::from_str(frame.body.get())?)?;
                                vec![json!({"v":1,"type":"telemetry.ack","id":Uuid::new_v4(),"session_id":generation,"reply_to":frame.id,"body":{"record_ids":ids}})]
                            }
                            "job.result"=>{
                                let report=frame.job_result().map_err(|_|"invalid job result")?;
                                if let Some(f)=&fleet{f.result(id,generation,report,config_trial_report,ota_applied_sha256)?;}
                                vec![]
                            },
                            _=>return Err("unsupported operation".into()),
                        }};
                        for m in response {
                            if let Some(fleet)=&fleet{fleet.require_owner(id,generation)?;}
                            send_until_stopped(&mut ws, &mut stopped, m.to_string(), 5).await?;
                        }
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
            f.offline(id, generation)?;
        }
    }
    result
}

#[cfg(unix)]
fn watch_credentials(
    path: String,
    require_pins: bool,
    registry: Registry,
    sessions: Sessions,
    fleet: Option<Arc<fleet::Fleet>>,
) -> Result<(), Error> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut reload = signal(SignalKind::hangup())?;
    tokio::spawn(async move {
        while reload.recv().await.is_some() {
            let updated = registry::Registry::load(&path, require_pins);
            let mut registry = registry.lock().unwrap();
            if let Err(error) = updated.and_then(|updated| registry.replace_credentials(updated)) {
                eprintln!("device credential reload rejected: {error}");
                continue;
            }
            let mut sessions = sessions.lock().unwrap();
            let mut revoked = 0;
            sessions.retain(|id, session| {
                if registry
                    .authorize_ingress(*id, &session.fingerprint, session.ingress, session.peer)
                    .is_ok()
                {
                    return true;
                }
                let _ = session.stop.send(true);
                if let Some(fleet) = &fleet {
                    if let Err(error) = fleet.offline(*id, session.generation) {
                        eprintln!("failed to record revoked session offline: {error}");
                    }
                }
                revoked += 1;
                false
            });
            eprintln!("device credentials reloaded; closed {revoked} session(s)");
        }
    });
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args: Vec<String> = env::args().collect();
    if let [_, command, listen, key] = args.as_slice() {
        if command == "serve-time" {
            return time_bootstrap::serve(listen, key).await;
        }
    }
    let [_, listen, cert, key, ca, registry] = args.as_slice() else {
        return Err("usage: ognivo-relay LISTEN CERT KEY DEVICE_CA REGISTRY.json | serve-time LISTEN PKCS8_KEY".into());
    };
    let vpn_ingress = match env::var("OGNIVO_VPN_INGRESS") {
        Ok(value) => Some(value),
        Err(env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let ingress = registry::Ingress::from_env(vpn_ingress.as_deref(), listen)?;
    let require_pins = match env::var("OGNIVO_REQUIRE_CERT_PINS") {
        Ok(value) if value == "1" => true,
        Ok(value) if value == "0" => false,
        Err(env::VarError::NotPresent) => false,
        _ => return Err("OGNIVO_REQUIRE_CERT_PINS must be 0 or 1".into()),
    };
    #[cfg(unix)]
    let registry_path = registry;
    let registry = Arc::new(Mutex::new(registry::Registry::load(
        registry,
        require_pins,
    )?));
    let sessions = Sessions::default();
    let verifier = client_trust(ca)?;
    let tls = tls(cert, key, verifier.clone())?;
    let fleet = match env::var("OGNIVO_FLEET_CONFIG") {
        Ok(path) => Some(
            fleet::start(
                &path,
                fleet::TlsInputs {
                    cert,
                    key,
                    verifier,
                    renewal: tls.clone(),
                    vpn_addr: (ingress == registry::Ingress::RouterVpn).then(|| {
                        listen
                            .parse::<SocketAddr>()
                            .expect("validated VPN listener")
                            .ip()
                    }),
                },
                registry.clone(),
                sessions.clone(),
            )
            .await?,
        ),
        Err(_) => None,
    };
    let listener = TcpListener::bind(listen).await?;
    #[cfg(unix)]
    watch_credentials(
        registry_path.clone(),
        require_pins,
        registry.clone(),
        sessions.clone(),
        fleet.clone(),
    )?;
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
            if let Err(e) = serve(socket, tls, reg, sessions, fleet, ingress).await {
                eprintln!("session ended: {e}");
            }
        });
    }
}

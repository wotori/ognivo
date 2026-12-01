//! Same-origin routes for the optional Fleet browser console.
use crate::{
    fleet::{Denied, Fleet},
    web_session::{Callback, SessionError, WebSessions, CALLBACK_PATH},
    Error,
};
use axum::{
    body::Bytes,
    extract::{Query, Request, State},
    http::{
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION,
            REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
        },
        HeaderMap, HeaderValue, Method, StatusCode, Uri,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Duration,
};

#[derive(Deserialize)]
pub(crate) struct Options {
    origin: String,
    client_id: String,
    client_secret_file: PathBuf,
    issuer_ca_file: Option<PathBuf>,
    #[serde(default)]
    scopes: Vec<String>,
    assets: PathBuf,
}

pub(crate) struct Console {
    sessions: OnceLock<WebSessions>,
    fleet: Arc<Fleet>,
    index: Bytes,
    script: Bytes,
    style: Bytes,
}

type Shared = Arc<Console>;
type Reply = Result<Response, BrowserError>;

impl Console {
    pub(crate) fn start(fleet: Arc<Fleet>, issuer: String, opts: Options) -> Result<Shared, Error> {
        let secret = fs::read_to_string(&opts.client_secret_file)
            .map_err(|_| "unable to read Fleet console client secret")?;
        let issuer_ca = opts.issuer_ca_file.map(fs::read).transpose()?;
        let index = Bytes::from(fs::read(opts.assets.join("index.html"))?);
        let script = Bytes::from(fs::read(opts.assets.join("app.js"))?);
        let style = Bytes::from(fs::read(opts.assets.join("style.css"))?);
        if [&index, &script, &style]
            .into_iter()
            .any(|asset| asset.is_empty())
        {
            return Err("empty Fleet console asset".into());
        }
        let console = Arc::new(Self {
            sessions: OnceLock::new(),
            fleet,
            index,
            script,
            style,
        });
        let startup = console.clone();
        let secret = secret.trim_end_matches(['\r', '\n']).to_owned();
        // Device sessions and explicit API credentials remain independent of IdP availability.
        tokio::spawn(async move {
            loop {
                match WebSessions::discover(
                    &opts.origin,
                    &issuer,
                    opts.client_id.clone(),
                    secret.clone(),
                    opts.scopes.clone(),
                    issuer_ca.as_deref(),
                )
                .await
                {
                    Ok(sessions) => {
                        let _ = startup.sessions.set(sessions);
                        break;
                    }
                    Err(SessionError::ProviderUnavailable) => {
                        tokio::time::sleep(Duration::from_secs(15)).await;
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(console)
    }

    fn sessions(&self) -> Result<&WebSessions, SessionError> {
        self.sessions.get().ok_or(SessionError::ProviderUnavailable)
    }

    pub(crate) fn mount(self: Shared, fleet_api: Router) -> Router {
        let fleet_api = fleet_api.route_layer(middleware::from_fn_with_state(
            self.clone(),
            browser_authorization,
        ));
        fleet_api.merge(
            Router::new()
                .route("/console", get(index_redirect))
                .route("/console/", get(index))
                .route("/console/app.js", get(script))
                .route("/console/style.css", get(style))
                .route("/console/auth/login", get(login))
                .route(CALLBACK_PATH, get(callback))
                .route("/api/v1/console/session", get(session))
                .route("/api/v1/console/logout", post(logout))
                .with_state(self),
        )
    }
}

struct BrowserError(SessionError);

impl From<SessionError> for BrowserError {
    fn from(error: SessionError) -> Self {
        Self(error)
    }
}

impl IntoResponse for BrowserError {
    fn into_response(self) -> Response {
        let denied = match self.0 {
            SessionError::AuthenticationRequired => Denied(401, "login_required"),
            SessionError::InvalidLogin => Denied(400, "invalid_login"),
            SessionError::WrongOrigin | SessionError::InvalidCsrf => {
                Denied(403, "invalid_origin_or_csrf")
            }
            SessionError::InvalidOperator => Denied(403, "fleet_access_denied"),
            SessionError::ProviderUnavailable => Denied(503, "identity_provider_unavailable"),
            SessionError::InvalidConfiguration | SessionError::StoreUnavailable => {
                Denied(503, "console_unavailable")
            }
        };
        let mut response = denied.into_response();
        no_store(&mut response);
        response
    }
}

fn authority(uri: &Uri) -> Option<&str> {
    uri.authority().map(|value| value.as_str())
}

fn no_store(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
}

fn redirect(location: HeaderValue) -> Response {
    let mut response = (StatusCode::SEE_OTHER, [(LOCATION, location)]).into_response();
    no_store(&mut response);
    response
}

fn asset(mime: &'static str, content: Bytes) -> Response {
    let mut response = ([(CONTENT_TYPE, mime)], content).into_response();
    no_store(&mut response);
    let headers = response.headers_mut();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    ));
    response
}

async fn index_redirect() -> Response {
    redirect(HeaderValue::from_static("/console/"))
}

async fn index(State(console): State<Shared>) -> Response {
    asset("text/html; charset=utf-8", console.index.clone())
}

async fn script(State(console): State<Shared>) -> Response {
    asset("text/javascript; charset=utf-8", console.script.clone())
}

async fn style(State(console): State<Shared>) -> Response {
    asset("text/css; charset=utf-8", console.style.clone())
}

async fn login(State(console): State<Shared>, headers: HeaderMap, uri: Uri) -> Reply {
    let result = console.sessions()?.begin_login(&headers, authority(&uri))?;
    let mut response = redirect(result.location);
    response.headers_mut().append(SET_COOKIE, result.cookie);
    Ok(response)
}

async fn callback(
    State(console): State<Shared>,
    headers: HeaderMap,
    uri: Uri,
    Query(query): Query<Callback>,
) -> Reply {
    let cookies = console
        .sessions()?
        .finish_login(&headers, authority(&uri), query, |bearer| {
            console.fleet.browser_operator(bearer)
        })
        .await?;
    let mut response = redirect(HeaderValue::from_static("/console/"));
    for cookie in cookies {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    Ok(response)
}

async fn session(State(console): State<Shared>, headers: HeaderMap, uri: Uri) -> Reply {
    let session = console
        .sessions()?
        .read_session(&headers, authority(&uri))?;
    let mut response = Json(session.view).into_response();
    no_store(&mut response);
    Ok(response)
}

async fn logout(State(console): State<Shared>, headers: HeaderMap, uri: Uri) -> Reply {
    let cookies = console.sessions()?.logout(&headers, authority(&uri))?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    for cookie in cookies {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    no_store(&mut response);
    Ok(response)
}

/// This middleware is installed only on the Fleet console's management API.
/// Meter exchange, raw streaming and firmware downloads use explicit credentials.
async fn browser_authorization(
    State(console): State<Shared>,
    mut request: Request,
    next: Next,
) -> Response {
    if request.headers().contains_key(AUTHORIZATION) {
        return next.run(request).await;
    }
    let sessions = match console.sessions() {
        Ok(sessions) => sessions,
        Err(error) => return BrowserError(error).into_response(),
    };
    let auth = if matches!(*request.method(), Method::GET | Method::HEAD) {
        sessions.read_session(request.headers(), authority(request.uri()))
    } else {
        sessions.write_session(request.headers(), authority(request.uri()))
    };
    let session = match auth {
        Ok(session) => session,
        Err(error) => return BrowserError(error).into_response(),
    };
    request
        .headers_mut()
        .insert(AUTHORIZATION, session.authorization());
    let mut response = next.run(request).await;
    no_store(&mut response);
    response
}

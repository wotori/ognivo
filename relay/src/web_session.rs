//! OpenID Connect and the in-memory browser session boundary for Fleet.
//!
//! The router publishes only the browser view of a session. Fleet must still validate
//! the original access token and authorize each operation on behalf of the operator.
use axum::http::{
    header::{self, HeaderName},
    HeaderMap, HeaderValue,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use openidconnect::{
    core::{
        CoreAuthDisplay, CoreAuthenticationFlow, CoreClaimName, CoreClaimType, CoreClient,
        CoreClientAuthMethod, CoreGrantType, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm,
        CoreJweKeyManagementAlgorithm, CoreJwsSigningAlgorithm, CoreResponseMode, CoreResponseType,
        CoreSubjectIdentifierType, CoreTokenType,
    },
    reqwest,
    url::Url,
    AccessTokenHash, AdditionalProviderMetadata, AsyncHttpClient, AuthType, AuthorizationCode,
    ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest,
    HttpResponse, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    ProviderMetadata, RedirectUrl, Scope, TokenResponse,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt,
    future::Future,
    pin::Pin,
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

pub(crate) const CALLBACK_PATH: &str = "/console/auth/callback";
const LOGIN_COOKIE: &str = "__Host-ognivo_fleet_login";
const SESSION_COOKIE: &str = "__Host-ognivo_fleet_session";
const CSRF_HEADER: HeaderName = HeaderName::from_static("x-csrf-token");
const LOGIN_TTL: Duration = Duration::from_secs(300);
const SESSION_TTL: Duration = Duration::from_secs(900);
const MAX_PENDING: usize = 256;
const MAX_SESSIONS: usize = 1024;
const MAX_PROVIDER_RESPONSE: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionError {
    InvalidConfiguration,
    WrongOrigin,
    InvalidLogin,
    AuthenticationRequired,
    InvalidCsrf,
    InvalidOperator,
    ProviderUnavailable,
    StoreUnavailable,
}

impl fmt::Display for SessionError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidConfiguration => "invalid browser authentication configuration",
            Self::WrongOrigin => "unexpected browser origin",
            Self::InvalidLogin => "invalid or expired login",
            Self::AuthenticationRequired => "browser session required",
            Self::InvalidCsrf => "invalid CSRF token",
            Self::InvalidOperator => "Fleet access token was not accepted",
            Self::ProviderUnavailable => "OpenID Connect provider unavailable",
            Self::StoreUnavailable => "browser session store unavailable",
        };
        out.write_str(message)
    }
}
impl std::error::Error for SessionError {}

fn https_url(raw: &str) -> Result<Url, SessionError> {
    let url = Url::parse(raw).map_err(|_| SessionError::InvalidConfiguration)?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(SessionError::InvalidConfiguration);
    }
    Ok(url)
}

#[derive(Clone)]
struct BrowserOrigin {
    origin: String,
    default_port: bool,
}

impl BrowserOrigin {
    fn new(raw: &str) -> Result<Self, SessionError> {
        let url = https_url(raw)?;
        if url.path() != "/" || url.query().is_some() {
            return Err(SessionError::InvalidConfiguration);
        }
        Ok(Self {
            origin: url.origin().ascii_serialization(),
            default_port: url.port().is_none(),
        })
    }

    fn check_target(
        &self,
        headers: &HeaderMap,
        authority: Option<&str>,
    ) -> Result<(), SessionError> {
        let configured = self.origin.strip_prefix("https://").unwrap();
        let matches = |value: &str| {
            value.eq_ignore_ascii_case(configured)
                || self.default_port
                    && value
                        .strip_suffix(":443")
                        .is_some_and(|host| host.eq_ignore_ascii_case(configured))
        };
        let host = one_header(headers, &header::HOST).map_err(|_| SessionError::WrongOrigin)?;
        if (authority.is_none() && host.is_none())
            || authority.is_some_and(|value| !matches(value))
            || host.is_some_and(|value| !matches(value))
        {
            return Err(SessionError::WrongOrigin);
        }
        Ok(())
    }

    fn check_write(&self, headers: &HeaderMap) -> Result<(), SessionError> {
        if one_header(headers, &header::ORIGIN).ok().flatten() != Some(self.origin.as_str()) {
            return Err(SessionError::WrongOrigin);
        }
        Ok(())
    }
}

fn one_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).into_iter();
    let first = values
        .next()
        .map(|value| value.to_str().map_err(|_| ()))
        .transpose()?;
    if values.next().is_some() {
        return Err(());
    }
    Ok(first)
}

fn random_secret() -> Result<String, SessionError> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| SessionError::StoreUnavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn token_shape(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut found = None;
    for header in headers.get_all(header::COOKIE) {
        for part in header.to_str().map_err(|_| ())?.split(';') {
            let Some((key, value)) = part.trim().split_once('=') else {
                continue;
            };
            if key == name && (found.replace(value).is_some() || !token_shape(value)) {
                return Err(());
            }
        }
    }
    Ok(found)
}

fn cookie(name: &str, value: &str, ttl: Duration) -> HeaderValue {
    let same_site = if name == LOGIN_COOKIE {
        "Lax"
    } else {
        "Strict"
    };
    let mut value = HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite={same_site}",
        ttl.as_secs()
    ))
    .expect("cookie uses fixed and URL-safe values");
    value.set_sensitive(true);
    value
}

fn csrf_matches(headers: &HeaderMap, expected: &str) -> bool {
    one_header(headers, &CSRF_HEADER)
        .ok()
        .flatten()
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(expected.as_bytes())))
}

#[derive(Clone, Serialize)]
pub(crate) struct SessionView {
    pub(crate) display_name: String,
    pub(crate) organization: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) csrf_token: String,
}

/// Provided by Fleet only after normal JWT issuer, audience, and signature validation.
pub(crate) struct FleetOperator {
    pub(crate) subject: String,
    pub(crate) organization: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) expires_at: i64,
}

#[derive(Clone)]
pub(crate) struct BrowserSession {
    pub(crate) view: SessionView,
    authorization: HeaderValue,
    expires: Instant,
    token_expiration: i64,
}

impl BrowserSession {
    pub(crate) fn authorization(&self) -> HeaderValue {
        self.authorization.clone()
    }
}

struct PendingLogin {
    state: String,
    nonce: Nonce,
    verifier: PkceCodeVerifier,
    old_session: Option<String>,
    expires: Instant,
}

#[derive(Default)]
struct Store {
    pending: HashMap<String, PendingLogin>,
    sessions: HashMap<String, BrowserSession>,
}

impl Store {
    fn save_login(
        &mut self,
        headers: &HeaderMap,
        binding: String,
        pending: PendingLogin,
        now: Instant,
    ) -> Result<(), SessionError> {
        self.pending.retain(|_, login| login.expires > now);
        if let Some(old) =
            cookie_value(headers, LOGIN_COOKIE).map_err(|_| SessionError::InvalidLogin)?
        {
            self.pending.remove(old);
        }
        if self.pending.len() >= MAX_PENDING || self.pending.contains_key(&binding) {
            return Err(SessionError::StoreUnavailable);
        }
        self.pending.insert(binding, pending);
        Ok(())
    }

    fn consume_login(
        &mut self,
        headers: &HeaderMap,
        state: &str,
        now: Instant,
    ) -> Result<PendingLogin, SessionError> {
        let binding = cookie_value(headers, LOGIN_COOKIE)
            .ok()
            .flatten()
            .ok_or(SessionError::InvalidLogin)?;
        let login = self
            .pending
            .get(binding)
            .ok_or(SessionError::InvalidLogin)?;
        if login.expires <= now
            || !token_shape(state)
            || !bool::from(login.state.as_bytes().ct_eq(state.as_bytes()))
        {
            return Err(SessionError::InvalidLogin);
        }
        self.pending
            .remove(binding)
            .ok_or(SessionError::InvalidLogin)
    }

    fn insert_session(
        &mut self,
        id: String,
        session: BrowserSession,
        old: Option<String>,
        now: Instant,
        unix_now: i64,
    ) -> Result<(), SessionError> {
        self.sessions
            .retain(|_, session| session.expires > now && session.token_expiration > unix_now);
        let replaces = old
            .as_ref()
            .is_some_and(|key| self.sessions.contains_key(key));
        if (!replaces && self.sessions.len() >= MAX_SESSIONS) || self.sessions.contains_key(&id) {
            return Err(SessionError::StoreUnavailable);
        }
        if let Some(old) = old {
            self.sessions.remove(&old);
        }
        self.sessions.insert(id, session);
        Ok(())
    }

    fn active_session(
        &mut self,
        id: &str,
        now: Instant,
        unix_now: i64,
    ) -> Result<BrowserSession, SessionError> {
        if let Some(session) = self.sessions.get(id) {
            if session.expires > now && session.token_expiration > unix_now {
                return Ok(session.clone());
            }
            self.sessions.remove(id);
        }
        Err(SessionError::AuthenticationRequired)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ProviderExtensions {
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
}
impl AdditionalProviderMetadata for ProviderExtensions {}
type Metadata = ProviderMetadata<
    ProviderExtensions,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;
type ProviderClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

struct ProviderHttp {
    client: reqwest::Client,
    origin: openidconnect::url::Origin,
}

impl ProviderHttp {
    fn check_url(&self, url: &Url) -> Result<(), SessionError> {
        if url.origin() != self.origin
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(SessionError::InvalidConfiguration);
        }
        Ok(())
    }

    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        let (parts, body) = request.into_parts();
        let url = https_url(&parts.uri.to_string())?;
        self.check_url(&url)?;
        let mut response = self
            .client
            .request(parts.method, url)
            .headers(parts.headers)
            .body(body)
            .send()
            .await
            .map_err(|_| SessionError::ProviderUnavailable)?;
        let mut builder = axum::http::Response::builder().status(response.status());
        builder
            .headers_mut()
            .unwrap()
            .clone_from(response.headers());
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| SessionError::ProviderUnavailable)?
        {
            if chunk.len() > MAX_PROVIDER_RESPONSE - body.len() {
                return Err(SessionError::ProviderUnavailable);
            }
            body.extend_from_slice(&chunk);
        }
        builder
            .body(body)
            .map_err(|_| SessionError::ProviderUnavailable)
    }
}

impl<'client> AsyncHttpClient<'client> for ProviderHttp {
    type Error = SessionError;
    type Future =
        Pin<Box<dyn Future<Output = Result<HttpResponse, SessionError>> + Send + 'client>>;

    fn call(&'client self, request: HttpRequest) -> Self::Future {
        Box::pin(self.send(request))
    }
}

#[derive(Deserialize)]
pub(crate) struct Callback {
    pub(crate) state: String,
    pub(crate) code: Option<String>,
    pub(crate) error: Option<String>,
    pub(crate) iss: Option<String>,
}

pub(crate) struct LoginRedirect {
    pub(crate) location: HeaderValue,
    pub(crate) cookie: HeaderValue,
}

pub(crate) struct WebSessions {
    origin: BrowserOrigin,
    issuer: String,
    client: ProviderClient,
    http: ProviderHttp,
    allowed_signatures: Vec<CoreJwsSigningAlgorithm>,
    scopes: Vec<Scope>,
    store: Mutex<Store>,
}

impl WebSessions {
    /// Discover one issuer over HTTPS. All OIDC endpoints must share its origin
    /// and the deployment must advertise Authorization Code with S256 PKCE.
    pub(crate) async fn discover(
        origin: &str,
        issuer: &str,
        client_id: String,
        client_secret: String,
        scopes: Vec<String>,
        issuer_ca_pem: Option<&[u8]>,
    ) -> Result<Self, SessionError> {
        let origin = BrowserOrigin::new(origin)?;
        let issuer_url = https_url(issuer)?;
        if issuer_url.query().is_some() || client_id.is_empty() || client_secret.is_empty() {
            return Err(SessionError::InvalidConfiguration);
        }
        let mut http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(10));
        if let Some(pem) = issuer_ca_pem {
            let roots = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|_| SessionError::InvalidConfiguration)?;
            if roots.is_empty() {
                return Err(SessionError::InvalidConfiguration);
            }
            for root in roots {
                http = http.add_root_certificate(root);
            }
        }
        let http = ProviderHttp {
            client: http
                .build()
                .map_err(|_| SessionError::InvalidConfiguration)?,
            origin: issuer_url.origin(),
        };
        let provider = Metadata::discover_async(
            IssuerUrl::new(issuer.to_owned()).map_err(|_| SessionError::InvalidConfiguration)?,
            &http,
        )
        .await
        .map_err(|_| SessionError::ProviderUnavailable)?;
        http.check_url(provider.authorization_endpoint().url())?;
        http.check_url(
            provider
                .token_endpoint()
                .ok_or(SessionError::InvalidConfiguration)?
                .url(),
        )?;
        if !provider
            .additional_metadata()
            .code_challenge_methods_supported
            .iter()
            .any(|method| method == "S256")
            || provider
                .token_endpoint_auth_methods_supported()
                .is_some_and(|methods| !methods.contains(&CoreClientAuthMethod::ClientSecretBasic))
            || provider
                .grant_types_supported()
                .is_some_and(|grants| !grants.contains(&CoreGrantType::AuthorizationCode))
        {
            return Err(SessionError::InvalidConfiguration);
        }
        let allowed_signatures: Vec<_> = provider
            .id_token_signing_alg_values_supported()
            .iter()
            .filter(|algorithm| {
                matches!(
                    algorithm,
                    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256
                        | CoreJwsSigningAlgorithm::RsaSsaPssSha256
                        | CoreJwsSigningAlgorithm::EdDsa
                )
            })
            .cloned()
            .collect();
        if allowed_signatures.is_empty() {
            return Err(SessionError::InvalidConfiguration);
        }
        let callback = RedirectUrl::new(format!("{}{CALLBACK_PATH}", origin.origin))
            .map_err(|_| SessionError::InvalidConfiguration)?;
        let client = CoreClient::from_provider_metadata(
            provider,
            ClientId::new(client_id),
            Some(ClientSecret::new(client_secret)),
        )
        .set_auth_type(AuthType::BasicAuth)
        .set_redirect_uri(callback);
        Ok(Self {
            origin,
            issuer: issuer.to_owned(),
            client,
            http,
            allowed_signatures,
            scopes: scopes.into_iter().map(Scope::new).collect(),
            store: Mutex::new(Store::default()),
        })
    }

    pub(crate) fn begin_login(
        &self,
        headers: &HeaderMap,
        authority: Option<&str>,
    ) -> Result<LoginRedirect, SessionError> {
        self.origin.check_target(headers, authority)?;
        let binding = random_secret()?;
        let state = random_secret()?;
        let nonce = Nonce::new(random_secret()?);
        let verifier = PkceCodeVerifier::new(random_secret()?);
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        let (location, state, nonce) = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || CsrfToken::new(state),
                move || nonce,
            )
            .add_scopes(self.scopes.iter().cloned())
            .set_pkce_challenge(challenge)
            .url();
        let now = Instant::now();
        let pending = PendingLogin {
            state: state.secret().clone(),
            nonce,
            verifier,
            old_session: cookie_value(headers, SESSION_COOKIE)
                .map_err(|_| SessionError::AuthenticationRequired)?
                .map(str::to_owned),
            expires: now + LOGIN_TTL,
        };
        let location = HeaderValue::from_str(location.as_str())
            .map_err(|_| SessionError::InvalidConfiguration)?;
        let binding_cookie = cookie(LOGIN_COOKIE, &binding, LOGIN_TTL);
        self.store
            .lock()
            .map_err(|_| SessionError::StoreUnavailable)?
            .save_login(headers, binding, pending, now)?;
        Ok(LoginRedirect {
            location,
            cookie: binding_cookie,
        })
    }

    /// The returned cookies establish the session and clear the temporary login binding.
    /// The caller supplies the existing Fleet JWT validator, which must authenticate
    /// the access token and return operator attributes from its validated claims.
    pub(crate) async fn finish_login(
        &self,
        headers: &HeaderMap,
        authority: Option<&str>,
        callback: Callback,
        fleet_operator: impl FnOnce(&HeaderValue) -> Option<FleetOperator>,
    ) -> Result<[HeaderValue; 2], SessionError> {
        self.origin.check_target(headers, authority)?;
        if callback.iss.is_some_and(|issuer| issuer != self.issuer) {
            return Err(SessionError::InvalidLogin);
        }
        let pending = self
            .store
            .lock()
            .map_err(|_| SessionError::StoreUnavailable)?
            .consume_login(headers, &callback.state, Instant::now())?;
        let code = callback
            .code
            .filter(|code| callback.error.is_none() && !code.is_empty() && code.len() <= 4096)
            .ok_or(SessionError::InvalidLogin)?;
        let tokens = self
            .client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|_| SessionError::InvalidConfiguration)?
            .set_pkce_verifier(pending.verifier)
            .request_async(&self.http)
            .await
            .map_err(|_| SessionError::InvalidLogin)?;
        if tokens.token_type() != &CoreTokenType::Bearer {
            return Err(SessionError::InvalidOperator);
        }
        let id_token = tokens.id_token().ok_or(SessionError::InvalidLogin)?;
        let verifier = self
            .client
            .id_token_verifier()
            .set_allowed_algs(self.allowed_signatures.clone());
        let identity = id_token
            .claims(&verifier, &pending.nonce)
            .map_err(|_| SessionError::InvalidLogin)?;
        if let Some(expected_hash) = identity.access_token_hash() {
            let bad_hash = |_| SessionError::InvalidLogin;
            let actual = AccessTokenHash::from_token(
                tokens.access_token(),
                id_token.signing_alg().map_err(bad_hash)?,
                id_token.signing_key(&verifier).map_err(bad_hash)?,
            )
            .map_err(|_| SessionError::InvalidLogin)?;
            if !bool::from(
                expected_hash
                    .as_str()
                    .as_bytes()
                    .ct_eq(actual.as_str().as_bytes()),
            ) {
                return Err(SessionError::InvalidLogin);
            }
        }
        let raw = tokens.access_token().secret();
        if raw.is_empty() || raw.len() > 16_384 || !raw.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(SessionError::InvalidOperator);
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {raw}"))
            .map_err(|_| SessionError::InvalidOperator)?;
        authorization.set_sensitive(true);
        let operator = fleet_operator(&authorization).ok_or(SessionError::InvalidOperator)?;
        if operator.subject != identity.subject().as_str()
            || operator.organization.is_empty()
            || operator.organization.len() > 256
            || operator.organization.chars().any(char::is_control)
            || operator.scopes.len() > 64
            || operator.scopes.iter().any(|scope| scope.len() > 128)
        {
            return Err(SessionError::InvalidOperator);
        }
        let display_name = identity
            .name()
            .and_then(|names| names.get(None))
            .map(|name| name.as_str())
            .filter(|name| {
                !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
            })
            .unwrap_or(identity.subject().as_str())
            .to_owned();
        let unix_now = OffsetDateTime::now_utc().unix_timestamp();
        let expiration = operator.expires_at.min(identity.expiration().timestamp());
        let token_ttl = u64::try_from(expiration.saturating_sub(unix_now))
            .map(Duration::from_secs)
            .map_err(|_| SessionError::InvalidOperator)?;
        let seconds = SESSION_TTL
            .min(token_ttl)
            .min(tokens.expires_in().unwrap_or(SESSION_TTL))
            .as_secs();
        let now = Instant::now();
        if seconds == 0 || pending.expires <= now {
            return Err(SessionError::InvalidLogin);
        }
        let ttl = Duration::from_secs(seconds);
        let id = random_secret()?;
        let session = BrowserSession {
            view: SessionView {
                display_name,
                organization: operator.organization,
                scopes: operator.scopes,
                csrf_token: random_secret()?,
            },
            authorization,
            expires: now + ttl,
            token_expiration: expiration,
        };
        let session_cookie = cookie(SESSION_COOKIE, &id, ttl);
        self.store
            .lock()
            .map_err(|_| SessionError::StoreUnavailable)?
            .insert_session(id, session, pending.old_session, now, unix_now)?;
        Ok([session_cookie, cookie(LOGIN_COOKIE, "", Duration::ZERO)])
    }

    fn authenticate<'headers>(
        &self,
        headers: &'headers HeaderMap,
        authority: Option<&str>,
        write: bool,
    ) -> Result<(&'headers str, BrowserSession), SessionError> {
        self.origin.check_target(headers, authority)?;
        if write {
            self.origin.check_write(headers)?;
        }
        let id = cookie_value(headers, SESSION_COOKIE)
            .ok()
            .flatten()
            .ok_or(SessionError::AuthenticationRequired)?;
        let session = self
            .store
            .lock()
            .map_err(|_| SessionError::StoreUnavailable)?
            .active_session(
                id,
                Instant::now(),
                OffsetDateTime::now_utc().unix_timestamp(),
            )?;
        if write && !csrf_matches(headers, &session.view.csrf_token) {
            return Err(SessionError::InvalidCsrf);
        }
        Ok((id, session))
    }

    pub(crate) fn read_session(
        &self,
        headers: &HeaderMap,
        authority: Option<&str>,
    ) -> Result<BrowserSession, SessionError> {
        self.authenticate(headers, authority, false)
            .map(|(_, session)| session)
    }

    pub(crate) fn write_session(
        &self,
        headers: &HeaderMap,
        authority: Option<&str>,
    ) -> Result<BrowserSession, SessionError> {
        self.authenticate(headers, authority, true)
            .map(|(_, session)| session)
    }

    pub(crate) fn logout(
        &self,
        headers: &HeaderMap,
        authority: Option<&str>,
    ) -> Result<[HeaderValue; 2], SessionError> {
        let (id, _) = self.authenticate(headers, authority, true)?;
        let mut store = self
            .store
            .lock()
            .map_err(|_| SessionError::StoreUnavailable)?;
        store.sessions.remove(id);
        if let Ok(Some(binding)) = cookie_value(headers, LOGIN_COOKIE) {
            store.pending.remove(binding);
        }
        Ok([
            cookie(SESSION_COOKIE, "", Duration::ZERO),
            cookie(LOGIN_COOKIE, "", Duration::ZERO),
        ])
    }
}

#[cfg(test)]
#[path = "web_session_tests.rs"]
mod tests;

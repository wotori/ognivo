use super::*;
use openidconnect::core::{CoreIdToken, CoreJsonWebKeySet};
use ring::{digest, signature};
use serde_json::{json, Value};

const ORIGIN: &str = "https://fleet.example:8443";
const HOST: &str = "fleet.example:8443";
const ISSUER: &str = "https://login.example/realm";
const CLIENT: &str = "ognivo-console";

fn test_provider(keys: CoreJsonWebKeySet) -> WebSessions {
    let metadata: Metadata = serde_json::from_value(json!({
        "issuer": ISSUER,
        "authorization_endpoint": "https://login.example/authorize",
        "token_endpoint": "https://login.example/token",
        "jwks_uri": "https://login.example/jwks",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "code_challenge_methods_supported": ["S256"]
    }))
    .unwrap();
    let client = CoreClient::from_provider_metadata(
        metadata.set_jwks(keys),
        ClientId::new(CLIENT.into()),
        Some(ClientSecret::new("test-only-client-credential".into())),
    )
    .set_redirect_uri(RedirectUrl::new(format!("{ORIGIN}{CALLBACK_PATH}")).unwrap());
    WebSessions {
        origin: BrowserOrigin::new(ORIGIN).unwrap(),
        issuer: ISSUER.into(),
        client,
        http: ProviderHttp {
            client: reqwest::Client::new(),
            origin: Url::parse(ISSUER).unwrap().origin(),
        },
        allowed_signatures: vec![CoreJwsSigningAlgorithm::EdDsa],
        scopes: vec![Scope::new("gateway.read".into())],
        store: Mutex::new(Store::default()),
    }
}

fn browser_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static(HOST));
    headers
}

fn add_cookie(headers: &mut HeaderMap, name: &str, token: &str) {
    headers.append(
        header::COOKIE,
        HeaderValue::from_str(&format!("{name}={token}")).unwrap(),
    );
}

fn fake_session(now: Instant, expires_at: i64) -> BrowserSession {
    let mut authorization = HeaderValue::from_static("Bearer verified-fleet-token");
    authorization.set_sensitive(true);
    BrowserSession {
        view: SessionView {
            display_name: "Demo Operator".into(),
            organization: "demo".into(),
            scopes: vec!["gateway.read".into()],
            csrf_token: random_secret().unwrap(),
        },
        authorization,
        expires: now + SESSION_TTL,
        token_expiration: expires_at,
    }
}

#[test]
fn login_uses_pkce_and_binds_one_time_state_to_the_browser() {
    let site = test_provider(CoreJsonWebKeySet::new(vec![]));
    let mut headers = browser_headers();
    let login = site.begin_login(&headers, None).unwrap();
    let location = Url::parse(login.location.to_str().unwrap()).unwrap();
    let params: HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(location.origin(), Url::parse(ISSUER).unwrap().origin());
    assert_eq!(params["response_type"], "code");
    assert_eq!(params["redirect_uri"], format!("{ORIGIN}{CALLBACK_PATH}"));
    assert_eq!(params["scope"], "openid gateway.read");
    assert_eq!(params["code_challenge_method"], "S256");

    let binding_cookie = login.cookie.to_str().unwrap();
    let browser_pair = binding_cookie.split(';').next().unwrap();
    let (_, binding) = browser_pair.split_once('=').unwrap();
    assert!(login.cookie.is_sensitive());
    assert!(binding_cookie.contains("Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Lax"));
    assert!(!binding_cookie.contains("Domain="));
    assert_ne!(binding, params["state"]);

    let mut store = site.store.lock().unwrap();
    let pending = &store.pending[binding];
    let expected_challenge = URL_SAFE_NO_PAD.encode(digest::digest(
        &digest::SHA256,
        pending.verifier.secret().as_bytes(),
    ));
    assert_eq!(params["code_challenge"], expected_challenge);
    assert_eq!(params["state"], pending.state);
    assert_eq!(params["nonce"], *pending.nonce.secret());

    let now = Instant::now();
    assert_eq!(
        store.consume_login(&headers, &params["state"], now).err(),
        Some(SessionError::InvalidLogin)
    );
    add_cookie(&mut headers, LOGIN_COOKIE, binding);
    assert_eq!(
        store.consume_login(&headers, &params["nonce"], now).err(),
        Some(SessionError::InvalidLogin)
    );
    let mut duplicate = headers.clone();
    add_cookie(&mut duplicate, LOGIN_COOKIE, binding);
    assert_eq!(
        store.consume_login(&duplicate, &params["state"], now).err(),
        Some(SessionError::InvalidLogin)
    );
    assert_eq!(
        store
            .consume_login(&headers, &params["state"], now + LOGIN_TTL)
            .err(),
        Some(SessionError::InvalidLogin)
    );
    assert!(store.consume_login(&headers, &params["state"], now).is_ok());
    assert_eq!(
        store.consume_login(&headers, &params["state"], now).err(),
        Some(SessionError::InvalidLogin)
    );
}

#[test]
fn exact_origin_and_csrf_are_required_for_writes_and_logout() {
    let site = test_provider(CoreJsonWebKeySet::new(vec![]));
    let now = Instant::now();
    let unix_now = OffsetDateTime::now_utc().unix_timestamp();
    let id = random_secret().unwrap();
    let session = fake_session(now, unix_now + 60);
    let csrf = session.view.csrf_token.clone();
    site.store
        .lock()
        .unwrap()
        .insert_session(id.clone(), session, None, now, unix_now)
        .unwrap();
    let mut headers = browser_headers();
    add_cookie(&mut headers, SESSION_COOKIE, &id);

    let read = site.read_session(&headers, None).unwrap();
    let public = serde_json::to_value(&read.view).unwrap();
    assert_eq!(
        public,
        json!({
            "display_name": "Demo Operator",
            "organization": "demo",
            "scopes": ["gateway.read"],
            "csrf_token": csrf
        })
    );
    assert_eq!(read.authorization(), "Bearer verified-fleet-token");
    assert!(read.authorization().is_sensitive());
    assert!(!public.to_string().contains(&id));
    assert_eq!(
        site.write_session(&headers, None).err(),
        Some(SessionError::WrongOrigin)
    );

    for origin in [
        "null",
        "http://fleet.example:8443",
        "https://fleet.example",
        "https://evil.fleet.example:8443",
        "https://fleet.example:8443, https://evil.example",
    ] {
        headers.insert(header::ORIGIN, HeaderValue::from_static(origin));
        assert_eq!(
            site.write_session(&headers, None).err(),
            Some(SessionError::WrongOrigin)
        );
    }
    headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    headers.append(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    assert_eq!(
        site.write_session(&headers, None).err(),
        Some(SessionError::WrongOrigin)
    );

    headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    assert_eq!(
        site.logout(&headers, None).err(),
        Some(SessionError::InvalidCsrf)
    );
    headers.insert(CSRF_HEADER, HeaderValue::from_static("bad"));
    assert_eq!(
        site.write_session(&headers, None).err(),
        Some(SessionError::InvalidCsrf)
    );
    headers.insert(CSRF_HEADER, HeaderValue::from_str(&csrf).unwrap());
    headers.append(CSRF_HEADER, HeaderValue::from_str(&csrf).unwrap());
    assert_eq!(
        site.write_session(&headers, None).err(),
        Some(SessionError::InvalidCsrf)
    );
    headers.insert(CSRF_HEADER, HeaderValue::from_str(&csrf).unwrap());
    assert!(site.write_session(&headers, None).is_ok());

    let cleared = site.logout(&headers, None).unwrap();
    let session_cookie = cleared[0].to_str().unwrap();
    assert!(session_cookie.starts_with(&format!("{SESSION_COOKIE}=;")));
    assert!(session_cookie.contains("Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"));
    assert!(!session_cookie.contains("Domain="));
    assert_eq!(
        site.read_session(&headers, None).err(),
        Some(SessionError::AuthenticationRequired)
    );
}

#[test]
fn rejects_ambiguous_or_foreign_cookie_targets() {
    let origin = BrowserOrigin::new("https://fleet.example:443/").unwrap();
    assert!(origin
        .check_target(&HeaderMap::new(), Some("FLEET.example:443"))
        .is_ok());
    assert!(origin
        .check_target(&HeaderMap::new(), Some("fleet.example"))
        .is_ok());
    assert_eq!(
        origin.check_target(&HeaderMap::new(), Some("fleet.example:8443")),
        Err(SessionError::WrongOrigin)
    );
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static("other.example"));
    headers.insert(
        "x-forwarded-host",
        HeaderValue::from_static("fleet.example"),
    );
    assert_eq!(
        origin.check_target(&headers, Some("fleet.example")),
        Err(SessionError::WrongOrigin)
    );
    headers.insert(header::HOST, HeaderValue::from_static("fleet.example"));
    headers.append(header::HOST, HeaderValue::from_static("fleet.example"));
    assert_eq!(
        origin.check_target(&headers, None),
        Err(SessionError::WrongOrigin)
    );
    assert!(BrowserOrigin::new("https://fleet.example/path").is_err());
    assert!(BrowserOrigin::new("https://user@fleet.example/").is_err());
    assert!(BrowserOrigin::new("https://fleet.example/?x=1").is_err());

    let mut headers = HeaderMap::new();
    let token = random_secret().unwrap();
    add_cookie(&mut headers, SESSION_COOKIE, &token);
    add_cookie(&mut headers, SESSION_COOKIE, &token);
    assert!(cookie_value(&headers, SESSION_COOKIE).is_err());
}

#[test]
fn sessions_expire_against_monotonic_time_and_signed_expiry_and_rotate() {
    let now = Instant::now();
    let mut store = Store::default();
    let original = random_secret().unwrap();
    let next = random_secret().unwrap();
    store
        .insert_session(original.clone(), fake_session(now, 200), None, now, 100)
        .unwrap();
    store
        .insert_session(
            next.clone(),
            fake_session(now, 200),
            Some(original.clone()),
            now,
            100,
        )
        .unwrap();
    assert!(store.active_session(&original, now, 100).is_err());
    assert!(store.active_session(&next, now, 199).is_ok());
    assert!(store.active_session(&next, now, 200).is_err());
    store
        .insert_session(next.clone(), fake_session(now, 100_000), None, now, 100)
        .unwrap();
    assert!(store.active_session(&next, now + SESSION_TTL, 100).is_err());
}

#[test]
fn rejects_id_tokens_with_wrong_signature_issuer_audience_or_nonce() {
    let signing = signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pair = signature::Ed25519KeyPair::from_pkcs8(signing.as_ref()).unwrap();
    let public_key = signature::KeyPair::public_key(&pair);
    let jwk: CoreJsonWebKey = serde_json::from_value(json!({
        "kty":"OKP", "crv":"Ed25519", "kid":"auth-test", "use":"sig",
        "x":URL_SAFE_NO_PAD.encode(public_key.as_ref())
    }))
    .unwrap();
    let site = test_provider(CoreJsonWebKeySet::new(vec![jwk]));
    let verifier = site
        .client
        .id_token_verifier()
        .set_allowed_algs(site.allowed_signatures.clone());
    let nonce = Nonce::new(random_secret().unwrap());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let base = json!({
        "iss": ISSUER, "sub": "demo-operator", "aud": CLIENT,
        "iat": now, "exp": now + 60, "nonce": nonce.secret()
    });
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
    header.kid = Some("auth-test".into());
    let token = |claims: &Value, key: &[u8]| {
        let compact = jsonwebtoken::encode(
            &header,
            claims,
            &jsonwebtoken::EncodingKey::from_ed_der(key),
        )
        .unwrap();
        compact.parse::<CoreIdToken>().unwrap()
    };
    assert_eq!(
        token(&base, signing.as_ref())
            .claims(&verifier, &nonce)
            .unwrap()
            .subject()
            .as_str(),
        "demo-operator"
    );
    for (claim, wrong) in [
        ("iss", json!("https://other.example")),
        ("aud", json!("another-client")),
        ("nonce", json!("another-login")),
        ("exp", json!(now - 10)),
    ] {
        let mut claims = base.clone();
        claims[claim] = wrong;
        assert!(token(&claims, signing.as_ref())
            .claims(&verifier, &nonce)
            .is_err());
    }
    let wrong = signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    assert!(token(&base, wrong.as_ref())
        .claims(&verifier, &nonce)
        .is_err());
}

#[tokio::test]
async fn rejects_invalid_explicit_tls_roots_before_discovery() {
    let result = WebSessions::discover(
        ORIGIN,
        ISSUER,
        CLIENT.into(),
        "test-only-client-credential".into(),
        Vec::new(),
        Some(b"not a certificate bundle"),
    )
    .await;
    assert_eq!(result.err(), Some(SessionError::InvalidConfiguration));
}

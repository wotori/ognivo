use gateway_protocol::time_bootstrap as wire;
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use std::{fs::File, io::BufReader, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};

pub async fn serve(listen: &str, key_path: &str) -> Result<(), crate::Error> {
    let mut file = BufReader::new(File::open(key_path)?);
    let mut keys = rustls_pemfile::pkcs8_private_keys(&mut file);
    let der = keys.next().transpose()?.ok_or("missing PKCS#8 time key")?;
    if keys.next().is_some() {
        return Err("time signer requires one PKCS#8 key".into());
    }
    let rng = SystemRandom::new();
    let key = Arc::new(
        EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            der.secret_pkcs8_der(),
            &rng,
        )
        .map_err(|_| "time signer requires a named-curve P-256 PKCS#8 private key")?,
    );
    let listener = TcpListener::bind(listen).await?;
    let permits = Arc::new(Semaphore::new(16));
    eprintln!("time source listening {}", listener.local_addr()?);
    loop {
        let (mut socket, _) = listener.accept().await?;
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let key = key.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = timeout(Duration::from_secs(2), answer(&mut socket, &key)).await;
        });
    }
}

async fn answer(socket: &mut TcpStream, key: &EcdsaKeyPair) -> Option<()> {
    let mut request = [0; wire::REQUEST_SIZE];
    socket.read_exact(&mut request).await.ok()?;
    let utc = time::OffsetDateTime::now_utc().unix_timestamp();
    let data = wire::signed(&request, utc)?;
    let signature = key.sign(&SystemRandom::new(), &data).ok()?;
    let mut reply = [0; wire::RESPONSE_SIZE];
    reply[..wire::SIGNED_SIZE].copy_from_slice(&data);
    reply[wire::SIGNED_SIZE..].copy_from_slice(signature.as_ref());
    socket.write_all(&reply).await.ok()
}

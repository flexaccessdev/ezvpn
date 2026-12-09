//! ezvpn authentication: flexaccess-iroh's mutual, session-bound ML-DSA-87
//! transcript under ezvpn's own domain-separation context.
//!
//! The transcript — each side signing its connection's TLS exporter output,
//! on ML-KEM-1024 sessions only — is the shared [`flexaccess_iroh::auth`] one,
//! and the key format and files (`mldsa87-sec:` / `mldsa87-pub:` tokens, a
//! public key's SHA-384 as a `mldsa87-id:` public key ID or a `SHA384:`
//! server fingerprint, authorized-clients documents) are
//! [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys)'. A
//! private token and a public key ID each end in a checksum, so a mistyped
//! one is refused where it is read: by the loaders here and by
//! [`ClientKey::from_secret_str`]. This module owns only what makes it
//! ezvpn's: the context, the key-file loaders, and the authorization decision
//! in the server's handshake (`VpnServer::verify_client_auth`).
//!
//! ## Handshake
//! On every connection the server proves its key first ([`ServerProof`]). The
//! client checks that proof against the fingerprint it pinned for the server
//! before it sends anything else, then proves its own key in its
//! [`VpnHandshake`], whose public key ID the server must find in its
//! authorized-clients file.
//! Each proof is a signature of the connection's own TLS session, so a
//! captured one proves nothing on any other connection, and neither rests on
//! iroh's Ed25519 endpoint ids, which only route.
//!
//! Generate a client's key with `flexaccess-keys generate-client-key` and a
//! server's with `generate-server-key`; a client key's public key ID is
//! `flexaccess-keys show-client-key`, a server key's fingerprint
//! `flexaccess-keys show-server-key`.
//!
//! [`ServerProof`]: crate::tunnel::signaling::ServerProof
//! [`VpnHandshake`]: crate::tunnel::signaling::VpnHandshake

use anyhow::{Context, Result};
use flexaccess_iroh::auth::{verify_client_session_signature, verify_server_session_signature};
use flexaccess_iroh::flexaccess_keys::{self, PublicKey};
use iroh::endpoint::Connection;
use std::path::Path;

pub use flexaccess_iroh::auth::{AuthError, AuthorizedClients, ClientKey, ServerKey};
pub use flexaccess_iroh::flexaccess_keys::Fingerprint;

/// ezvpn's domain-separation context for both proofs, so a proof made for
/// another FlexAccess application sharing the key format and transcript never
/// passes here.
const AUTH_CONTEXT: &[u8] = b"ezvpn-auth-v1";

/// The server's proof for `conn`, sent with its public key before anything
/// else on the connection.
pub fn sign_server_proof(key: &ServerKey, conn: &Connection) -> Result<String> {
    Ok(key.sign_session(AUTH_CONTEXT, conn)?)
}

/// Whether the server's `public_key` token is the key `pinned` names and
/// `signature` proves it on `conn`. A malformed key is simply `false`, and so
/// is any proof on a session that is not ML-KEM-1024.
pub fn verify_server_proof(
    pinned: &Fingerprint,
    conn: &Connection,
    public_key: &str,
    signature: &str,
) -> bool {
    public_key.parse::<PublicKey>().is_ok_and(|public_key| {
        verify_server_session_signature(pinned, &public_key, AUTH_CONTEXT, conn, signature)
    })
}

/// The client's proof for `conn`. Send it only once [`verify_server_proof`]
/// passed.
pub fn sign_client_proof(key: &ClientKey, conn: &Connection) -> Result<String> {
    Ok(key.sign_session(AUTH_CONTEXT, conn)?)
}

/// Whether `signature` proves `public` on `conn`. Whether `public`'s public
/// key ID is in the authorized-clients file is the caller's check. `false` on
/// a session that is not ML-KEM-1024.
pub fn verify_client_proof(public: &PublicKey, conn: &Connection, signature: &str) -> bool {
    verify_client_session_signature(public, AUTH_CONTEXT, conn, signature)
}

/// Parse the fingerprint of the server's authentication key, which a client
/// pins (`SHA384:...`, as the server logs its own at startup and
/// `flexaccess-keys show-server-key` prints it).
pub fn parse_fingerprint(fingerprint: &str) -> Result<Fingerprint> {
    fingerprint
        .trim()
        .parse()
        .map_err(anyhow::Error::from)
        .context("Invalid server key fingerprint")
}

/// Load a client secret key from a shared-format key file (a bare
/// `mldsa87-sec:...` token, or the token preceded by `#` header lines).
pub fn load_client_key_from_file(path: &Path) -> Result<ClientKey> {
    let private = flexaccess_keys::load_private_key(path).map_err(anyhow::Error::from)?;
    Ok(private.into())
}

/// Load the server's own authentication key from a shared-format key file,
/// the same format as a client's.
pub fn load_server_key_from_file(path: &Path) -> Result<ServerKey> {
    let private = flexaccess_keys::load_private_key(path).map_err(anyhow::Error::from)?;
    Ok(private.into())
}

/// Load the server's authorized clients (shared authorized-clients document:
/// one client's `mldsa87-id:...` public key ID per line, optional trailing
/// comment naming the client, `#` lines and blank lines ignored).
pub fn load_authorized_clients(path: &Path) -> Result<AuthorizedClients> {
    flexaccess_keys::load_authorized_clients(path).map_err(anyhow::Error::from)
}

/// The public key ID (`mldsa87-id:...`) of `public`: what a client's owner
/// adds to the server's authorized-clients file to have the key admitted, as
/// `flexaccess-keys show-client-key` prints it.
pub fn public_key_id(public: &PublicKey) -> String {
    public.id().to_string()
}

/// Keys and loopback connections for tests of the handshake.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use flexaccess_keys::PrivateKey;

    /// A deterministic private key: generating one draws on the system RNG,
    /// which a test has no need to wait on.
    pub(crate) fn private_key(seed: u8) -> PrivateKey {
        PrivateKey::from_seed(&[seed; flexaccess_keys::SEED_LENGTH]).unwrap()
    }

    pub(crate) fn server_key(seed: u8) -> ServerKey {
        private_key(seed).into()
    }

    pub(crate) fn client_key(seed: u8) -> ClientKey {
        private_key(seed).into()
    }

    /// An authorized-clients set holding `keys`.
    pub(crate) fn authorized_clients(keys: &[&ClientKey]) -> AuthorizedClients {
        let document: String = keys
            .iter()
            .map(|key| format!("{}\n", public_key_id(&key.public_key())))
            .collect();
        flexaccess_keys::parse_authorized_clients(&document, "test").unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{client_key, private_key, server_key};
    use super::*;
    use iroh::RelayMode;
    use iroh::endpoint::{Endpoint, presets};
    use std::io::Write;
    use tempfile::NamedTempFile;

    const ALPN: &[u8] = b"ezvpn/test/auth/0";

    async fn endpoint() -> Endpoint {
        Endpoint::builder(presets::Empty)
            .relay_mode(RelayMode::Disabled)
            .crypto_provider(flexaccess_iroh::crypto::crypto_provider())
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    /// A connection from `client` to `server`, as both ends see it.
    async fn connect(client: &Endpoint, server: &Endpoint) -> (Connection, Connection) {
        let accepting = server.clone();
        let accept = tokio::spawn(async move { accepting.accept().await.unwrap().await.unwrap() });
        let dialed = client.connect(server.addr(), ALPN).await.unwrap();
        (dialed, accept.await.unwrap())
    }

    /// Both proofs verify on the connection they were made for, and under
    /// ezvpn's context only.
    #[tokio::test]
    async fn proofs_verify_both_ways_under_the_ezvpn_context() {
        let client = endpoint().await;
        let server = endpoint().await;
        let server_key = server_key(1);
        let client_key = client_key(42);
        let (dialed, accepted) = connect(&client, &server).await;

        let server_proof = sign_server_proof(&server_key, &accepted).unwrap();
        assert!(verify_server_proof(
            &server_key.fingerprint(),
            &dialed,
            &server_key.public_str(),
            &server_proof
        ));

        let client_proof = sign_client_proof(&client_key, &dialed).unwrap();
        assert!(verify_client_proof(
            &client_key.public_key(),
            &accepted,
            &client_proof
        ));

        // The same keys signing the same session under another application's
        // context (flextunnel shares the key format and transcript) prove
        // nothing here.
        let foreign = server_key
            .sign_session(b"flextunnel-auth-v1", &accepted)
            .unwrap();
        assert!(!verify_server_proof(
            &server_key.fingerprint(),
            &dialed,
            &server_key.public_str(),
            &foreign
        ));
        let foreign = client_key
            .sign_session(b"flextunnel-auth-v1", &dialed)
            .unwrap();
        assert!(!verify_client_proof(
            &client_key.public_key(),
            &accepted,
            &foreign
        ));

        client.close().await;
        server.close().await;
    }

    /// A server proving a key other than the pinned one, a proof in the other
    /// direction's place, and a proof made for another connection all fail.
    #[tokio::test]
    async fn rejects_wrong_pin_wrong_direction_and_other_session() {
        let client = endpoint().await;
        let server = endpoint().await;
        let server_key = server_key(1);
        let impostor = super::test_support::server_key(2);
        let client_key = client_key(42);
        let (dialed, accepted) = connect(&client, &server).await;

        let impostor_proof = sign_server_proof(&impostor, &accepted).unwrap();
        assert!(!verify_server_proof(
            &server_key.fingerprint(),
            &dialed,
            &impostor.public_str(),
            &impostor_proof
        ));
        // A malformed key token is no proof either.
        assert!(!verify_server_proof(
            &server_key.fingerprint(),
            &dialed,
            "mldsa87-pub:abc",
            &impostor_proof
        ));

        // The server's proof does not pass as a client's under the same key.
        let server_proof = sign_server_proof(&server_key, &accepted).unwrap();
        assert!(!verify_client_proof(
            &server_key.public_key(),
            &accepted,
            &server_proof
        ));

        let proof = sign_client_proof(&client_key, &dialed).unwrap();
        let (_other_dialed, other_accepted) = connect(&client, &server).await;
        assert!(!verify_client_proof(
            &client_key.public_key(),
            &other_accepted,
            &proof
        ));

        client.close().await;
        server.close().await;
    }

    #[test]
    fn retired_key_formats_are_rejected() {
        // Neither the pre-keypair ezvpn auth token nor an Ed25519 key of the
        // previous format is migrated.
        assert!(
            ClientKey::from_secret_str("vmfNFxTPDKB3jsM1Q8kzAvZnQHbmJ1W49Rk8i1S2Jzrze9Q").is_err()
        );
        assert!(
            ClientKey::from_secret_str("ed25519-sec:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                .is_err()
        );
    }

    /// `token` with the first character after its prefix replaced by another.
    fn mistyped(token: &str) -> String {
        let at = token.find(':').unwrap() + 1;
        let wrong = if token[at..].starts_with('A') {
            'B'
        } else {
            'A'
        };
        format!("{}{wrong}{}", &token[..at], &token[at + 1..])
    }

    /// A private key or a public key ID with one character mistyped is
    /// refused by whatever reads it (the inline secret of `--auth-key` and of
    /// the apps' `auth_key`, either key file, the authorized-clients file),
    /// with an error that says so and never repeats a private key.
    #[test]
    fn a_mistyped_key_or_public_key_id_is_refused_where_it_is_read() {
        let key = client_key(7);
        let id = public_key_id(&key.public_key());
        let (bad_secret, bad_id) = (mistyped(&key.secret_str()), mistyped(&id));
        let refusal = |error: anyhow::Error| {
            let error = format!("{error:#}");
            assert!(error.contains("checksum does not match"), "{error}");
            assert!(!error.contains(&bad_secret), "{error}");
            error
        };

        refusal(ClientKey::from_secret_str(&bad_secret).unwrap_err().into());
        let mut key_file = NamedTempFile::new().unwrap();
        writeln!(key_file, "{bad_secret}").unwrap();
        refusal(load_client_key_from_file(key_file.path()).unwrap_err());
        refusal(load_server_key_from_file(key_file.path()).unwrap_err());

        let mut authorized = NamedTempFile::new().unwrap();
        writeln!(authorized, "{id} alice laptop\n{bad_id} bob desktop").unwrap();
        let error = refusal(load_authorized_clients(authorized.path()).unwrap_err());
        assert!(error.contains(":2"), "{error}");
    }

    #[test]
    fn fingerprint_parses_as_the_server_logs_it() {
        let key = server_key(1);
        let shown = key.fingerprint().to_string();
        assert!(shown.starts_with(flexaccess_keys::FINGERPRINT_PREFIX));
        let parsed = parse_fingerprint(&format!("  {shown}\n")).unwrap();
        assert!(parsed.matches(&key.public_key()));
        assert!(!parsed.matches(&server_key(2).public_key()));

        assert!(parse_fingerprint("SHA384:abc").is_err());
        assert!(parse_fingerprint(&key.public_str()).is_err());
        // Nor is the key's public key ID, which names the same hash.
        assert!(parse_fingerprint(&public_key_id(&key.public_key())).is_err());
    }

    #[test]
    fn shared_key_file_reloads() {
        let private = private_key(7);
        // A key file: the key's public key ID on a line above its private token.
        let contents = format!("{}\n{}\n", private.public_key().id(), private.to_token());
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        let client = load_client_key_from_file(file.path()).unwrap();
        assert_eq!(client.public_key(), private.public_key());
        let server = load_server_key_from_file(file.path()).unwrap();
        assert_eq!(server.public_key(), private.public_key());

        let mut bad = NamedTempFile::new().unwrap();
        writeln!(bad, "# only comments here").unwrap();
        assert!(load_client_key_from_file(bad.path()).is_err());
        assert!(load_server_key_from_file(bad.path()).is_err());
    }

    #[test]
    fn authorized_clients_file_parses_and_rejects_other_tokens() {
        let a = client_key(1);
        let b = client_key(2);
        let a_id = public_key_id(&a.public_key());
        assert!(a_id.starts_with(flexaccess_keys::PUBLIC_KEY_ID_PREFIX));
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "# Authorized clients\n\n{a_id}").unwrap();
        writeln!(file, "{} alice laptop", public_key_id(&b.public_key())).unwrap();
        let clients = load_authorized_clients(file.path()).unwrap();
        assert_eq!(clients.len(), 2);
        assert!(clients.contains(&a.public_key()));
        assert!(!clients.contains(&client_key(3).public_key()));
        assert_eq!(clients.comment(&b.public_key()), Some("alice laptop"));

        // A secret key, a whole public key or a server fingerprint pasted into
        // the authorized-clients file is rejected.
        for wrong_line in [
            a.secret_str(),
            a.public_str(),
            a.public_key().fingerprint().to_string(),
        ] {
            let mut wrong = NamedTempFile::new().unwrap();
            writeln!(wrong, "{wrong_line}").unwrap();
            assert!(
                load_authorized_clients(wrong.path()).is_err(),
                "{wrong_line:.20}"
            );
        }
    }
}

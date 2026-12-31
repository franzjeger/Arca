//! WebDAV (Nextcloud, OwnCloud, Synology, Caddy, Nginx, …) as a [`RemoteStore`].
//!
//! Uses the exact same immutable-file protocol as [`crate::drive::DriveStore`]:
//! every push uploads a freshly named `arca-{unix_ms}-{sha16}-{rand8}.vault`
//! file with `If-None-Match: *`, so concurrent uploads from multiple devices
//! never overwrite each other. Only inputs already merged into a successful
//! upload are deleted afterwards.
//!
//! Security model: the remote server holds **ciphertext only**. Credentials are
//! supplied through [`WebDavCredentialStore`] (backed by the OS secret store),
//! never plaintext config files, and plaintext `http://` is refused for
//! non-loopback hosts.

use std::io::Read;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use reqwest::Method;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CycleError, RemoteFile, RemoteStore};

/// A validated, normalized WebDAV collection URL (always trailing `/`, HTTPS
/// for remote hosts, `http://` only for loopback, no query or fragment).
///
/// Encoding these invariants in a newtype makes invalid or insecure WebDAV
/// endpoints unrepresentable once constructed.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct WebDavUrl(String);

impl WebDavUrl {
    /// Validate and normalize a WebDAV base collection URL.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Enter a WebDAV server URL.".into());
        }
        let parsed =
            reqwest::Url::parse(trimmed).map_err(|_| "Enter a valid WebDAV URL (https://…).")?;
        let scheme = parsed.scheme();
        let host = parsed
            .host_str()
            .ok_or_else(|| "The WebDAV URL is missing a host name.".to_string())?;
        let is_loopback =
            host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
        if scheme != "https" && !(scheme == "http" && is_loopback) {
            return Err(
                "WebDAV sync requires https:// (http:// is allowed only for localhost).".into(),
            );
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(
                "The WebDAV folder URL must not include a query string or fragment.".into(),
            );
        }
        let mut normalized = parsed.to_string();
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        Ok(Self(normalized))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn host(&self) -> String {
        reqwest::Url::parse(&self.0)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| self.0.clone())
    }

    /// Build the URL for a single vault file after validating against path traversal.
    fn item_url(&self, id: &str) -> Result<String, CycleError> {
        if !valid_remote_id(id) {
            return Err(CycleError::Other("invalid remote vault filename".into()));
        }
        Ok(format!("{}{id}", self.0))
    }
}

/// Credentials for a WebDAV folder holding Arca's encrypted vault copies.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WebDavConfig {
    /// Validated base WebDAV collection URL.
    pub url: WebDavUrl,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for WebDavConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavConfig")
            .field("url", &self.url)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Platform storage for WebDAV credentials (OS keychain / Secret Service).
///
/// Mirrors [`crate::drive::RefreshTokenStore`]: `exists` must be cheap and must
/// never read the secret payload (so the 30s background tick never prompts).
pub trait WebDavCredentialStore: Send + Sync {
    fn exists(&self) -> bool;
    fn read(&self) -> Result<Option<WebDavConfig>, String>;
}

/// Normalize and validate a WebDAV base folder URL.
pub fn normalize_base_url(raw: &str) -> Result<String, String> {
    WebDavUrl::parse(raw).map(|url| url.as_str().to_string())
}

/// Display label for a WebDAV URL (host + optional username, never password).
pub fn account_label(config: &WebDavConfig) -> String {
    let host = config.url.host();
    if config.username.trim().is_empty() {
        host
    } else {
        format!("{}@{host}", config.username.trim())
    }
}

/// Validate a remote vault filename before interpolating it into a URL path.
fn valid_remote_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 128 {
        return false;
    }
    if id == "arca.vault" {
        return true;
    }
    if !id.starts_with("arca-") || !id.ends_with(".vault") {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn new_remote_id(bytes: &[u8]) -> Result<String, CycleError> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut rand_bytes = [0u8; 4];
    getrandom::fill(&mut rand_bytes)
        .map_err(|_| CycleError::Other("OS randomness unavailable".into()))?;
    let digest = Sha256::digest(bytes);
    let sha16 = HEXLOWER.encode(&digest[..8]);
    let rand8 = HEXLOWER.encode(&rand_bytes);
    Ok(format!("arca-{now_ms:016}-{sha16}-{rand8}.vault"))
}

fn classify(status: reqwest::StatusCode, what: &str) -> CycleError {
    if status.as_u16() == 401 || status.as_u16() == 403 {
        CycleError::Auth
    } else if status.as_u16() == 404 || status.as_u16() == 412 {
        CycleError::Conflict
    } else {
        CycleError::Other(format!("{what} HTTP {status}"))
    }
}

/// Extract vault filenames from a WebDAV `PROPFIND` XML multistatus response.
///
/// Parses `<href>` elements with any XML namespace prefix (`<D:href>`,
/// `<d:href>`, `<href>`) without pulling in an XML crate. Returns matching
/// filenames sorted oldest-first (`arca.vault` first, then lexicographical
/// `arca-{unix_ms:016}-….vault`).
fn parse_propfind_vault_ids(xml: &str) -> Result<Vec<String>, CycleError> {
    let lower = xml.to_ascii_lowercase();
    if !lower.contains("multistatus") {
        return Err(CycleError::Other(
            "WebDAV server returned an unexpected directory listing".into(),
        ));
    }
    let mut ids = Vec::new();
    let mut cursor = 0usize;
    let bytes = xml.as_bytes();
    while cursor < bytes.len() {
        let Some(lt_rel) = xml[cursor..].find('<') else {
            break;
        };
        let tag_start = cursor + lt_rel;
        let Some(gt_rel) = xml[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + gt_rel;
        let tag_inner = xml[tag_start + 1..tag_end].trim();
        cursor = tag_end + 1;

        if tag_inner.starts_with('/') || tag_inner.starts_with('!') || tag_inner.starts_with('?') {
            continue;
        }
        let tag_name = tag_inner
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let local = tag_name.rsplit(':').next().unwrap_or(tag_name);
        if !local.eq_ignore_ascii_case("href") || tag_inner.ends_with('/') {
            continue;
        }

        // Read inner text until the next `<`.
        let value_end = xml[cursor..]
            .find('<')
            .map_or(bytes.len(), |rel| cursor + rel);
        let raw_href = decode_xml_entities(xml[cursor..value_end].trim());
        cursor = value_end;

        let path_only = raw_href
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        let last_segment = path_only.rsplit('/').next().unwrap_or("");
        let decoded = percent_decode(last_segment);
        if valid_remote_id(&decoded) && !ids.contains(&decoded) {
            ids.push(decoded);
        }
    }
    ids.sort_by(|a, b| {
        let a_legacy = a == "arca.vault";
        let b_legacy = b == "arca.vault";
        b_legacy.cmp(&a_legacy).then_with(|| a.cmp(b))
    });
    Ok(ids)
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

pub struct WebDavStore {
    creds: Arc<dyn WebDavCredentialStore>,
    http: reqwest::blocking::Client,
}

impl WebDavStore {
    pub fn new(creds: Arc<dyn WebDavCredentialStore>) -> Self {
        Self {
            creds,
            http: crate::http::client(),
        }
    }

    fn load_config(&self) -> Result<WebDavConfig, CycleError> {
        self.creds
            .read()
            .map_err(CycleError::Other)?
            .ok_or_else(|| CycleError::Other("WebDAV sync is not configured".into()))
    }

    /// Verify that a candidate WebDAV folder URL and credentials work before
    /// persisting them.
    pub fn test_connection(config: &WebDavConfig) -> Result<String, String> {
        let http = crate::http::client();
        let method = Method::from_bytes(b"PROPFIND").map_err(|e| e.to_string())?;
        let req = apply_auth(
            http.request(method, config.url.as_str())
                .header("Depth", "0")
                .header("Content-Type", "application/xml; charset=utf-8")
                .body(
                    r#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>"#,
                ),
            config,
        );
        let resp = req
            .send()
            .map_err(|e| format!("Could not reach WebDAV server: {e}"))?;
        let status = resp.status();
        if status.as_u16() == 401 || status.as_u16() == 403 {
            return Err("WebDAV rejected those credentials (HTTP 401/403).".into());
        }
        if status.as_u16() == 404 {
            return Err(
                "WebDAV folder not found (HTTP 404). Create the folder on your server first."
                    .into(),
            );
        }
        if status.as_u16() != 207 && !status.is_success() {
            return Err(format!("WebDAV server returned HTTP {status}."));
        }
        Ok(account_label(config))
    }
}

fn apply_auth(
    req: reqwest::blocking::RequestBuilder,
    cfg: &WebDavConfig,
) -> reqwest::blocking::RequestBuilder {
    if cfg.username.is_empty() && cfg.password.is_empty() {
        req
    } else {
        req.basic_auth(&cfg.username, Some(&cfg.password))
    }
}

impl RemoteStore for WebDavStore {
    fn is_connected(&self) -> bool {
        self.creds.exists()
    }

    fn list(&self) -> Result<Vec<RemoteFile>, CycleError> {
        let cfg = self.load_config()?;
        let method = Method::from_bytes(b"PROPFIND")
            .map_err(|e| CycleError::Other(format!("invalid method: {e}")))?;
        let resp = apply_auth(
            self.http
                .request(method, cfg.url.as_str())
                .header("Depth", "1")
                .header("Content-Type", "application/xml; charset=utf-8")
                .body(
                    r#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>"#,
                ),
            &cfg,
        )
        .send()
        .map_err(|e| CycleError::Other(format!("WebDAV list failed: {e}")))?;
        if resp.status().as_u16() != 207 && !resp.status().is_success() {
            return Err(classify(resp.status(), "WebDAV list"));
        }
        let xml = resp
            .text()
            .map_err(|e| CycleError::Other(format!("WebDAV list unreadable: {e}")))?;
        let ids = parse_propfind_vault_ids(&xml)?;
        Ok(ids
            .into_iter()
            .map(|id| RemoteFile {
                checksum: id.clone(),
                id,
            })
            .collect())
    }

    fn download(&self, id: &str) -> Result<Vec<u8>, CycleError> {
        let cfg = self.load_config()?;
        let url = cfg.url.item_url(id)?;
        let resp = apply_auth(self.http.get(&url), &cfg)
            .send()
            .map_err(|e| CycleError::Other(format!("WebDAV download failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(classify(resp.status(), "WebDAV download"));
        }
        if resp
            .content_length()
            .is_some_and(|len| len > vault_core::MAX_VAULT_BYTES as u64)
        {
            return Err(CycleError::Other(
                "remote vault exceeds the size limit".into(),
            ));
        }
        let mut bytes = Vec::new();
        let limit = vault_core::MAX_VAULT_BYTES as u64 + 1;
        resp.take(limit)
            .read_to_end(&mut bytes)
            .map_err(|e| CycleError::Other(format!("WebDAV download interrupted: {e}")))?;
        if bytes.len() > vault_core::MAX_VAULT_BYTES {
            return Err(CycleError::Other(
                "remote vault exceeds the size limit".into(),
            ));
        }
        Ok(bytes)
    }

    fn checksum(&self, id: &str) -> Result<String, CycleError> {
        let cfg = self.load_config()?;
        let url = cfg.url.item_url(id)?;
        let resp = apply_auth(self.http.head(&url), &cfg)
            .send()
            .map_err(|e| CycleError::Other(format!("WebDAV preflight failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(classify(resp.status(), "WebDAV preflight"));
        }
        Ok(id.to_string())
    }

    fn delete(&self, id: &str) -> Result<(), CycleError> {
        let cfg = self.load_config()?;
        let url = cfg.url.item_url(id)?;
        let resp = apply_auth(self.http.delete(&url), &cfg)
            .send()
            .map_err(|e| CycleError::Other(format!("WebDAV delete failed: {e}")))?;
        if resp.status().is_success() || resp.status().as_u16() == 404 {
            Ok(())
        } else {
            Err(classify(resp.status(), "WebDAV delete"))
        }
    }

    fn upload(&self, existing: Option<&str>, bytes: &[u8]) -> Result<RemoteFile, CycleError> {
        let cfg = self.load_config()?;
        let id = match existing {
            Some(id) if valid_remote_id(id) => id.to_string(),
            Some(_) => return Err(CycleError::Other("invalid remote vault filename".into())),
            None => new_remote_id(bytes)?,
        };
        let url = cfg.url.item_url(&id)?;
        let mut req = apply_auth(
            self.http
                .put(&url)
                .header("Content-Type", "application/octet-stream")
                .body(bytes.to_vec()),
            &cfg,
        );
        if existing.is_none() {
            // Immutable publish: never silently overwrite an existing file.
            req = req.header("If-None-Match", "*");
        }
        let resp = req
            .send()
            .map_err(|e| CycleError::Other(format!("WebDAV upload failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(classify(resp.status(), "WebDAV upload"));
        }
        Ok(RemoteFile {
            checksum: id.clone(),
            id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    struct MemoryCreds(Mutex<Option<WebDavConfig>>);
    impl WebDavCredentialStore for MemoryCreds {
        fn exists(&self) -> bool {
            self.0.lock().unwrap().is_some()
        }
        fn read(&self) -> Result<Option<WebDavConfig>, String> {
            Ok(self.0.lock().unwrap().clone())
        }
    }

    #[test]
    fn enforces_https_for_non_loopback_hosts() {
        assert!(normalize_base_url("http://cloud.example.com/dav/").is_err());
        assert!(normalize_base_url("ftp://cloud.example.com/dav/").is_err());
        assert!(normalize_base_url("https://cloud.example.com/dav?x=1").is_err());
        assert_eq!(
            normalize_base_url("https://cloud.example.com/dav/arca").unwrap(),
            "https://cloud.example.com/dav/arca/"
        );
        assert_eq!(
            normalize_base_url("http://127.0.0.1:8080/dav").unwrap(),
            "http://127.0.0.1:8080/dav/"
        );
    }

    #[test]
    fn rejects_path_traversal_ids() {
        assert!(!valid_remote_id("../secret.vault"));
        assert!(!valid_remote_id("arca-123/../../etc/passwd"));
        assert!(!valid_remote_id("notes.txt"));
        assert!(valid_remote_id("arca.vault"));
        assert!(valid_remote_id(
            "arca-0001798711000000-0123456789abcdef-deadbeef.vault"
        ));
    }

    #[test]
    fn parses_propfind_xml_and_sorts_oldest_first() {
        let xml = r#"<?xml version="1.0"?>
        <D:multistatus xmlns:D="DAV:">
          <D:response><D:href>/dav/Arca/</D:href></D:response>
          <D:response><D:href>/dav/Arca/readme.txt</D:href></D:response>
          <D:response><d:href>/dav/Arca/arca-0000000000000200-aaaaaaaaaaaaaaaa-11111111.vault</d:href></D:response>
          <D:response><href>/dav/Arca/arca-0000000000000100-bbbbbbbbbbbbbbbb-22222222.vault</href></D:response>
          <D:response><D:href>/dav/Arca/arca.vault</D:href></D:response>
        </D:multistatus>"#;
        let ids = parse_propfind_vault_ids(xml).unwrap();
        assert_eq!(
            ids,
            vec![
                "arca.vault",
                "arca-0000000000000100-bbbbbbbbbbbbbbbb-22222222.vault",
                "arca-0000000000000200-aaaaaaaaaaaaaaaa-11111111.vault",
            ]
        );
    }

    type MockFiles = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

    fn handle_mock_request(stream: std::net::TcpStream, expected_auth: &str, store: &MockFiles) {
        let mut reader = BufReader::new(stream);
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
            return;
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            return;
        }
        let (method, path) = (parts[0], parts[1]);
        let (mut content_len, mut auth, mut if_none_match) = (0usize, String::new(), false);
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                if k == "content-length" {
                    content_len = v.parse().unwrap_or(0);
                } else if k == "authorization" {
                    auth = v.to_string();
                } else if k == "if-none-match" && v == "*" {
                    if_none_match = true;
                }
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            let _ = reader.read_exact(&mut body);
        }
        let mut stream = reader.into_inner();
        if auth != expected_auth {
            let _ = stream.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        let name = path.trim_start_matches("/dav/").to_string();
        let mut map = store.lock().unwrap();
        match method {
            "PROPFIND" => {
                let mut xml = String::from(
                    r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav/</d:href></d:response>"#,
                );
                for k in map.keys() {
                    xml.push_str(&format!(
                        "<d:response><d:href>/dav/{k}</d:href></d:response>"
                    ));
                }
                xml.push_str("</d:multistatus>");
                let _ = stream.write_all(format!(
                    "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    xml.len(), xml
                ).as_bytes());
            }
            "PUT" => {
                let resp: &[u8] = if if_none_match && map.contains_key(&name) {
                    b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    map.insert(name, body);
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(resp);
            }
            "GET" => {
                match map.get(&name) {
                    Some(data) => {
                        let _ = stream.write_all(
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", data.len()).as_bytes(),
                    );
                        let _ = stream.write_all(data);
                    }
                    None => write_status(&mut stream, "404 Not Found"),
                }
            }
            "HEAD" => write_status(
                &mut stream,
                if map.contains_key(&name) {
                    "200 OK"
                } else {
                    "404 Not Found"
                },
            ),
            "DELETE" => {
                map.remove(&name);
                write_status(&mut stream, "204 No Content");
            }
            _ => write_status(&mut stream, "405 Method Not Allowed"),
        }
    }

    fn write_status(stream: &mut std::net::TcpStream, status: &str) {
        let _ = stream.write_all(
            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
    }

    /// Minimal in-process HTTP/1.1 WebDAV server covering PROPFIND, PUT, GET, HEAD, DELETE.
    fn start_mock_webdav(expected_auth: &'static str) -> (String, MockFiles) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let files: MockFiles = Arc::new(Mutex::new(BTreeMap::new()));
        let store = files.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                handle_mock_request(stream, expected_auth, &store);
            }
        });
        (format!("http://127.0.0.1:{port}/dav/"), files)
    }

    #[test]
    fn full_remote_store_roundtrip_against_mock_webdav() {
        // Basic base64("frank:secret") == "ZnJhbms6c2VjcmV0"
        let (url, _files) = start_mock_webdav("Basic ZnJhbms6c2VjcmV0");
        let bad = WebDavConfig {
            url: WebDavUrl::parse(&url).unwrap(),
            username: "frank".into(),
            password: "wrong".into(),
        };
        assert!(WebDavStore::test_connection(&bad).is_err());

        let good = WebDavConfig {
            url: WebDavUrl::parse(&url).unwrap(),
            username: "frank".into(),
            password: "secret".into(),
        };
        assert_eq!(
            WebDavStore::test_connection(&good).unwrap(),
            "frank@127.0.0.1"
        );

        let store = WebDavStore::new(Arc::new(MemoryCreds(Mutex::new(Some(good)))));
        assert!(store.is_connected());
        assert!(store.list().unwrap().is_empty());

        let payload = b"encrypted-vault-payload";
        let uploaded = store.upload(None, payload).unwrap();
        assert_eq!(store.list().unwrap(), vec![uploaded.clone()]);
        assert_eq!(store.checksum(&uploaded.id).unwrap(), uploaded.checksum);
        assert_eq!(store.download(&uploaded.id).unwrap(), payload);

        store.delete(&uploaded.id).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert_eq!(store.checksum(&uploaded.id), Err(CycleError::Conflict));
    }
}

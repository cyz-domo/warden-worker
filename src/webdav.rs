use std::net::Ipv4Addr;

use base64::{engine::general_purpose, Engine as _};
use js_sys::{ArrayBuffer, Object, Reflect, Uint8Array};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

use crate::error::AppError;

#[wasm_bindgen::prelude::wasm_bindgen]
extern "C" {
    #[wasm_bindgen::prelude::wasm_bindgen(js_name = fetch)]
    fn web_fetch(url: &str, init: &Object) -> js_sys::Promise;
}

const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:"><d:prop><d:displayname/><d:getcontentlength/><d:resourcetype/></d:prop></d:propfind>"#;
const MAX_REMOTE_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_REDIRECTS: usize = 3;

pub struct WebDavClient {
    base: String,
    authorization: Option<String>,
}

fn set(object: &Object, key: &str, value: &wasm_bindgen::JsValue) {
    let _ = Reflect::set(object, &wasm_bindgen::JsValue::from_str(key), value);
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0
        || is_cgnat
}

fn parse_authority(url: &str) -> Result<(String, u16), AppError> {
    let invalid = |message: &str| AppError::BadRequest(message.to_string());
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| invalid("The WebDAV address must be a full https:// URL."))?;
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid(
            "The WebDAV address needs a host without credentials.",
        ));
    }
    if authority.starts_with('[') {
        return Err(invalid(
            "The WebDAV host is not reachable from Workers or is not allowed.",
        ));
    }
    let (host_raw, port) = match authority.split_once(':') {
        Some((host, port_text)) => {
            if port_text.is_empty() || host.contains(':') || port_text.contains(':') {
                return Err(invalid("The WebDAV address has an invalid port."));
            }
            let port = port_text
                .parse::<u16>()
                .map_err(|_| invalid("The WebDAV address has an invalid port."))?;
            (host, port)
        }
        None => (authority, 443),
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".local")
        || host.ends_with(".localhost")
        || host.ends_with(".internal")
        || host.parse::<Ipv4Addr>().is_ok_and(is_disallowed_ipv4)
    {
        return Err(invalid(
            "The WebDAV host is not reachable from Workers or is not allowed.",
        ));
    }
    Ok((host, port))
}

fn validate_url(url: &str, allow_query: bool) -> Result<String, AppError> {
    let trimmed = url.trim();
    let invalid = |message: &str| AppError::BadRequest(message.to_string());
    if !trimmed.starts_with("https://") {
        return Err(invalid(
            "The WebDAV address must be a full https:// directory URL.",
        ));
    }
    if trimmed
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(invalid("The WebDAV address contains whitespace."));
    }
    if trimmed.contains('#') || (!allow_query && trimmed.contains('?')) {
        return Err(invalid(if allow_query {
            "The WebDAV address must not contain a fragment."
        } else {
            "The WebDAV address must not contain a query string or fragment."
        }));
    }
    let _ = parse_authority(trimmed)?;
    Ok(trimmed.to_string())
}

fn validate_base(url: &str) -> Result<String, AppError> {
    let validated = validate_url(url, false)?;
    Ok(if validated.ends_with('/') {
        validated
    } else {
        format!("{validated}/")
    })
}

fn resolve_redirect(current_url: &str, location: &str) -> Result<String, AppError> {
    let location = location.trim();
    if location.is_empty() {
        return Err(AppError::BadRequest(
            "WebDAV returned an empty redirect location.".to_string(),
        ));
    }
    if location.starts_with("https://") {
        return Ok(location.to_string());
    }
    if location.starts_with("http://") {
        return Err(AppError::BadRequest(
            "WebDAV redirect must use https://.".to_string(),
        ));
    }
    if location.starts_with("//") {
        return Ok(format!("https:{location}"));
    }
    let rest = current_url
        .strip_prefix("https://")
        .ok_or_else(|| AppError::BadRequest("Invalid WebDAV URL.".to_string()))?;
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if location.starts_with('/') {
        return Ok(format!("https://{authority}{location}"));
    }
    let without_query = current_url.split('?').next().unwrap_or(current_url);
    let prefix = match without_query.rfind('/') {
        Some(idx) if idx >= 8 => &without_query[..=idx],
        _ => return Ok(format!("https://{authority}/{location}")),
    };
    Ok(format!("{prefix}{location}"))
}

impl WebDavClient {
    pub fn new(
        url: &str,
        username: Option<&str>,
        password: Option<&str>,
    ) -> Result<Self, AppError> {
        let base = validate_base(url)?;
        let authorization = match (username, password) {
            (Some(username), Some(password)) if !username.is_empty() => Some(format!(
                "Basic {}",
                general_purpose::STANDARD.encode(format!("{username}:{password}"))
            )),
            _ => None,
        };
        Ok(Self {
            base,
            authorization,
        })
    }

    pub fn base_url(&self) -> String {
        self.base.clone()
    }

    fn file_url(&self, name: &str) -> String {
        format!("{}{}", self.base, name)
    }

    async fn request(
        &self,
        method: &str,
        url: &str,
        content_type: Option<&str>,
        depth: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), AppError> {
        let base_origin = parse_authority(&self.base)?;
        let mut current_url = url.to_string();
        let mut current_method = method.to_string();
        let mut current_body = body.map(|bytes| bytes.to_vec());
        let mut send_auth = true;

        for redirect_count in 0..=MAX_REDIRECTS {
            let init = Object::new();
            set(
                &init,
                "method",
                &wasm_bindgen::JsValue::from_str(&current_method),
            );
            set(
                &init,
                "redirect",
                &wasm_bindgen::JsValue::from_str("manual"),
            );
            let headers = Object::new();
            if send_auth {
                if let Some(authorization) = &self.authorization {
                    set(
                        &headers,
                        "authorization",
                        &wasm_bindgen::JsValue::from_str(authorization),
                    );
                }
            }
            if current_body.is_some() {
                if let Some(content_type) = content_type {
                    set(
                        &headers,
                        "content-type",
                        &wasm_bindgen::JsValue::from_str(content_type),
                    );
                }
            }
            if current_method == method {
                if let Some(depth) = depth {
                    set(&headers, "depth", &wasm_bindgen::JsValue::from_str(depth));
                }
            }
            set(&init, "headers", headers.as_ref());
            if let Some(body) = current_body.as_deref() {
                let array = Uint8Array::new_from_slice(body);
                set(&init, "body", array.as_ref());
            }

            let promise = web_fetch(&current_url, &init);
            let response_value = JsFuture::from(promise).await.map_err(|error| {
                AppError::BadRequest(format!("WebDAV request failed: {error:?}"))
            })?;
            let response: web_sys::Response = response_value.dyn_into().map_err(|_| {
                AppError::BadRequest("WebDAV returned an invalid response.".to_string())
            })?;
            let status = response.status();

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let location = response
                    .headers()
                    .get("location")
                    .ok()
                    .flatten()
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty());
                if let Some(location) = location {
                    if redirect_count == MAX_REDIRECTS {
                        return Err(AppError::BadRequest(
                            "WebDAV returned too many redirects.".to_string(),
                        ));
                    }
                    let target = resolve_redirect(&current_url, &location)?;
                    let target = validate_url(&target, true)?;
                    let same_origin = parse_authority(&target)? == base_origin;
                    if !same_origin && current_method != "GET" {
                        return Err(AppError::BadRequest(
                            "Cross-origin WebDAV redirect is not allowed for this operation."
                                .to_string(),
                        ));
                    }
                    if !same_origin {
                        send_auth = false;
                    }
                    if status == 303 {
                        current_method = "GET".to_string();
                        current_body = None;
                    }
                    current_url = target;
                    continue;
                }
            }

            let buffer = JsFuture::from(response.array_buffer().map_err(|_| AppError::Internal)?)
                .await
                .map_err(|_| {
                    AppError::BadRequest("WebDAV response could not be read.".to_string())
                })?;
            let buffer: ArrayBuffer = buffer.dyn_into().map_err(|_| AppError::Internal)?;
            let bytes = Uint8Array::new(&buffer).to_vec();
            return Ok((status, bytes));
        }

        Err(AppError::BadRequest(
            "WebDAV returned too many redirects.".to_string(),
        ))
    }

    fn status_error(action: &str, status: u16, body: &[u8]) -> AppError {
        let detail = String::from_utf8_lossy(body);
        let detail = detail.trim();
        let detail = if detail.is_empty() {
            String::new()
        } else {
            format!(": {}", detail.chars().take(200).collect::<String>())
        };
        AppError::BadRequest(format!("WebDAV {action} failed with HTTP {status}{detail}"))
    }

    async fn mkcol(&self, url: &str) -> Result<(), AppError> {
        let (status, body) = self.request("MKCOL", url, None, None, None).await?;
        match status {
            200 | 201 | 204 | 301 | 403 | 405 => Ok(()),
            // Collections that already exist answer 405 per RFC 4918, but some
            // providers (e.g. Jianguoyun, including its /dav/ service root)
            // answer 409 AncestorsNotFound instead. Whether the collection is
            // usable is decided by the PROPFIND that follows.
            409 => Ok(()),
            _ => Err(Self::status_error("MKCOL", status, &body)),
        }
    }

    async fn dir_exists(&self, url: &str) -> Result<bool, AppError> {
        let (status, body) = self
            .request(
                "PROPFIND",
                url,
                Some("application/xml; charset=utf-8"),
                Some("0"),
                Some(PROPFIND_BODY.as_bytes()),
            )
            .await?;
        match status {
            200 | 207 => Ok(true),
            404 | 409 => Ok(false),
            401 | 403 => Err(Self::status_error("PROPFIND", status, &body)),
            _ => Ok(false),
        }
    }

    pub async fn ensure_dir(&self) -> Result<(), AppError> {
        // Most of the time the configured collection already exists. Checking
        // first also avoids MKCOL on a service root (Jianguoyun answers 409
        // for /dav/ even though it exists).
        if self.dir_exists(&self.base).await? {
            return Ok(());
        }

        let rest = &self.base[8..];
        if let Some(slash) = rest.find('/') {
            let authority = &rest[..slash];
            let path = &rest[slash + 1..];
            let mut prefix = format!("https://{authority}");
            for segment in path.split('/').filter(|segment| !segment.is_empty()) {
                prefix.push('/');
                prefix.push_str(segment);
                prefix.push('/');
                self.mkcol(&prefix).await?;
            }
        }

        if self.dir_exists(&self.base).await? {
            Ok(())
        } else {
            Err(AppError::BadRequest(
                "The WebDAV backup directory does not exist and could not be created.".to_string(),
            ))
        }
    }

    pub async fn put(&self, name: &str, body: &[u8]) -> Result<(), AppError> {
        let url = self.file_url(name);
        let mut result = self
            .request(
                "PUT",
                &url,
                Some("application/octet-stream"),
                None,
                Some(body),
            )
            .await?;
        if result.0 == 409 {
            self.ensure_dir().await?;
            result = self
                .request(
                    "PUT",
                    &url,
                    Some("application/octet-stream"),
                    None,
                    Some(body),
                )
                .await?;
        }
        match result.0 {
            200 | 201 | 204 => Ok(()),
            status => Err(Self::status_error("upload", status, &result.1)),
        }
    }

    pub async fn get(&self, name: &str) -> Result<Vec<u8>, AppError> {
        let (status, body) = self
            .request("GET", &self.file_url(name), None, None, None)
            .await?;
        match status {
            200 => {
                if body.len() > MAX_REMOTE_FILE_BYTES {
                    return Err(AppError::BadRequest(
                        "The remote backup is larger than 64 MiB.".to_string(),
                    ));
                }
                Ok(body)
            }
            404 => Err(AppError::NotFound("Backup file not found.".to_string())),
            status => Err(Self::status_error("download", status, &body)),
        }
    }

    pub async fn delete(&self, name: &str) -> Result<(), AppError> {
        let (status, body) = self
            .request("DELETE", &self.file_url(name), None, None, None)
            .await?;
        match status {
            200 | 204 | 404 => Ok(()),
            status => Err(Self::status_error("delete", status, &body)),
        }
    }

    /// Returns remote file names in the configured collection, newest name first.
    pub async fn list(&self) -> Result<Vec<String>, AppError> {
        let (status, body) = self
            .request(
                "PROPFIND",
                &self.base,
                Some("application/xml; charset=utf-8"),
                Some("1"),
                Some(PROPFIND_BODY.as_bytes()),
            )
            .await?;
        match status {
            200 | 207 => {}
            404 => return Ok(Vec::new()),
            status => return Err(Self::status_error("list", status, &body)),
        }
        let text = String::from_utf8_lossy(&body);
        let mut names = Vec::new();
        let mut cursor = 0usize;
        while let Some(start) = text[cursor..].find('<') {
            let start = cursor + start;
            let Some(end) = text[start..].find('>') else {
                break;
            };
            let end = start + end;
            let raw = text[start + 1..end].trim();
            let tag = raw
                .trim_end_matches('/')
                .rsplit(':')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            cursor = end + 1;
            if raw.starts_with('/') || tag != "href" {
                continue;
            }
            let Some(close) = text[cursor..].find('<') else {
                break;
            };
            let value = text[cursor..cursor + close].trim();
            cursor += close;
            let name = value
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or_default();
            if name.starts_with("warden-") && name.ends_with(".enc") {
                names.push(name.to_string());
            }
        }
        names.sort();
        names.dedup();
        names.reverse();
        Ok(names)
    }

    pub async fn test(&self) -> Result<(), AppError> {
        self.ensure_dir().await?;
        self.list().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_base_rejects_private_and_cgnat_ips() {
        for url in [
            "https://10.0.0.1/dav/",
            "https://172.16.0.1/dav/",
            "https://172.31.255.254/dav/",
            "https://192.168.1.1/dav/",
            "https://100.64.0.1/dav/",
            "https://100.127.255.254/dav/",
            "https://127.0.0.1/dav/",
            "https://169.254.169.254/dav/",
            "https://0.0.0.0/dav/",
            "https://224.0.0.1/dav/",
            "https://255.255.255.255/dav/",
            "https://[::1]/dav/",
            "https://localhost/dav/",
            "https://service.internal/dav/",
            "http://dav.example.com/dav/",
        ] {
            assert!(validate_base(url).is_err(), "expected reject for {url}");
        }
    }

    #[test]
    fn validate_base_accepts_public_https() {
        assert_eq!(
            validate_base("https://dav.jianguoyun.com/dav/warden").unwrap(),
            "https://dav.jianguoyun.com/dav/warden/"
        );
        assert_eq!(
            validate_base("https://1.1.1.1:8443/dav/").unwrap(),
            "https://1.1.1.1:8443/dav/"
        );
        assert_eq!(
            validate_base("https://100.63.255.254/dav/").unwrap(),
            "https://100.63.255.254/dav/"
        );
    }

    #[test]
    fn origin_comparison_normalizes_host_and_port() {
        assert_eq!(
            parse_authority("https://DAV.Example.COM/a/b").unwrap(),
            parse_authority("https://dav.example.com:443/c?d=1").unwrap()
        );
        assert_ne!(
            parse_authority("https://dav.example.com/a").unwrap(),
            parse_authority("https://dav.example.com:8443/a").unwrap()
        );
    }

    #[test]
    fn resolve_redirect_handles_relative_and_rejects_http() {
        let base = "https://dav.example.com/backup/warden-1.enc";
        assert_eq!(
            resolve_redirect(base, "/other/path?token=1").unwrap(),
            "https://dav.example.com/other/path?token=1"
        );
        assert_eq!(
            resolve_redirect(base, "warden-2.enc").unwrap(),
            "https://dav.example.com/backup/warden-2.enc"
        );
        assert_eq!(
            resolve_redirect(base, "https://cdn.example.net/file?sig=abc").unwrap(),
            "https://cdn.example.net/file?sig=abc"
        );
        assert_eq!(
            resolve_redirect(base, "//cdn.example.net/file").unwrap(),
            "https://cdn.example.net/file"
        );
        assert!(resolve_redirect(base, "http://cdn.example.net/file").is_err());
    }
}

use std::{
    fmt,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
    sync::Arc,
    time::Duration,
};

use lmu_protocol::wire::AdminResponse;
use serde::{de::DeserializeOwned, Serialize};
use url::Url;

use crate::tls;

pub const DEFAULT_SERVICE_URL: &str = "http://127.0.0.1:7878";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Ligne JSON échangée sur le socket Unix local.
pub fn admin_call(
    runtime_dir: &Path,
    request: &lmu_protocol::wire::AdminRequest,
) -> Result<AdminResponse, String> {
    let path = runtime_dir.join("admin.sock");
    let mut stream = UnixStream::connect(&path).map_err(|error| {
        format!(
            "socket admin {} injoignable ({error}) — le service tourne-t-il ?",
            path.display()
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut payload = serde_json::to_vec(request).map_err(|error| error.to_string())?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .map_err(|error| format!("écriture admin : {error}"))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|error| format!("lecture admin : {error}"))?;
    if line.is_empty() {
        return Err("réponse admin vide".to_owned());
    }
    serde_json::from_str(line.trim_end())
        .map_err(|error| format!("réponse admin invalide : {error}"))
}

#[derive(Debug)]
pub struct HttpError {
    pub status: Option<u16>,
    pub code: String,
    pub message: String,
}

impl HttpError {
    fn local(code: &str, message: String) -> Self {
        Self {
            status: None,
            code: code.to_owned(),
            message,
        }
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(status) => write!(
                formatter,
                "HTTP {status} ({}) : {}",
                self.code, self.message
            ),
            None => write!(formatter, "{}", self.message),
        }
    }
}

/// Construit un agent HTTP(S). Une URL `https` exige une empreinte ; une URL
/// `http` n'est acceptée que sur loopback. Il n'existe aucun repli implicite
/// entre les deux.
pub fn build_agent(base_url: &str, fingerprint: Option<&str>) -> Result<ureq::Agent, HttpError> {
    let url = Url::parse(base_url).map_err(|error| {
        HttpError::local("invalid_url", format!("URL du service invalide : {error}"))
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(HttpError::local(
            "invalid_url",
            "l'URL du service ne doit pas contenir d'identifiants".to_owned(),
        ));
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(HttpError::local(
            "invalid_url",
            "l'URL du service doit désigner uniquement un hôte et un port".to_owned(),
        ));
    }

    match url.scheme() {
        "http" => {
            if !is_loopback_host(&url) {
                return Err(HttpError::local(
                    "insecure_transport",
                    "HTTP est interdit hors loopback : utiliser HTTPS et une empreinte TLS"
                        .to_owned(),
                ));
            }
            if fingerprint.is_some() {
                return Err(HttpError::local(
                    "invalid_configuration",
                    "une empreinte TLS est fournie pour une URL HTTP".to_owned(),
                ));
            }
            Ok(ureq::AgentBuilder::new()
                .redirects(0)
                .timeout_connect(CONNECT_TIMEOUT)
                .timeout_read(IO_TIMEOUT)
                .timeout_write(IO_TIMEOUT)
                .timeout(TOTAL_TIMEOUT)
                .build())
        }
        "https" => {
            let fingerprint = fingerprint.ok_or_else(|| {
                HttpError::local(
                    "missing_tls_fingerprint",
                    "URL HTTPS sans empreinte TLS épinglée : fournir --tls-fingerprint".to_owned(),
                )
            })?;
            let config = tls::client_config(fingerprint)
                .map_err(|message| HttpError::local("invalid_tls_fingerprint", message))?;
            Ok(ureq::AgentBuilder::new()
                .redirects(0)
                .tls_config(Arc::new(config))
                .timeout_connect(CONNECT_TIMEOUT)
                .timeout_read(IO_TIMEOUT)
                .timeout_write(IO_TIMEOUT)
                .timeout(TOTAL_TIMEOUT)
                .build())
        }
        other => Err(HttpError::local(
            "invalid_url",
            format!("schéma d'URL non supporté : {other}"),
        )),
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain("localhost")) => true,
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    }
}

pub fn post_json<B: Serialize, R: DeserializeOwned>(
    base_url: &str,
    path: &str,
    body: &B,
    fingerprint: Option<&str>,
) -> Result<R, HttpError> {
    let agent = build_agent(base_url, fingerprint)?;
    let url = service_url(base_url, path);
    finish(agent.post(&url).send_json(body))
}

pub fn get_json<R: DeserializeOwned>(
    base_url: &str,
    path: &str,
    fingerprint: Option<&str>,
) -> Result<R, HttpError> {
    let agent = build_agent(base_url, fingerprint)?;
    let url = service_url(base_url, path);
    finish(agent.get(&url).call())
}

fn service_url(base_url: &str, path: &str) -> String {
    format!("{}{}", base_url.trim_end_matches('/'), path)
}

fn finish<R: DeserializeOwned>(
    result: Result<ureq::Response, ureq::Error>,
) -> Result<R, HttpError> {
    match result {
        Ok(response) => {
            let status = response.status();
            if (300..400).contains(&status) {
                return Err(HttpError {
                    status: Some(status),
                    code: "redirect_refused".to_owned(),
                    message: format!(
                        "redirection HTTP {status} refusée : le client ne change pas d'hôte ni de transport"
                    ),
                });
            }
            response.into_json::<R>().map_err(|error| HttpError {
                status: None,
                code: "invalid_response".to_owned(),
                message: format!("réponse illisible : {error}"),
            })
        }
        Err(ureq::Error::Status(status, response)) => {
            let text = response.into_string().unwrap_or_default();
            let parsed: Option<serde_json::Value> = serde_json::from_str(&text).ok();
            let code = parsed
                .as_ref()
                .and_then(|value| value.get("error"))
                .and_then(|value| value.as_str())
                .unwrap_or("http_error")
                .to_owned();
            let message = parsed
                .as_ref()
                .and_then(|value| value.get("message"))
                .and_then(|value| value.as_str())
                .map(str::to_owned)
                .unwrap_or_else(|| text.trim().to_owned());
            Err(HttpError {
                status: Some(status),
                code,
                message,
            })
        }
        Err(error) => Err(HttpError {
            status: None,
            code: "transport".to_owned(),
            message: format!("transport : {error}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_is_restricted_to_loopback() {
        assert!(build_agent("http://127.0.0.1:7878", None).is_ok());
        assert!(build_agent("http://localhost:7878", None).is_ok());
        assert!(build_agent("http://[::1]:7878", None).is_ok());
        assert!(build_agent("http://192.168.1.10:7878", None).is_err());
        assert!(build_agent("http://127.0.0.1:7878", Some(&"00".repeat(32))).is_err());
    }

    #[test]
    fn redirect_response_is_not_followed() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            stream
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
        });

        let error = get_json::<serde_json::Value>(&format!("http://{address}"), "/v1/status", None)
            .unwrap_err();
        assert_eq!(error.status, Some(302));
        assert_eq!(error.code, "redirect_refused");
        server.join().unwrap();
    }

    #[test]
    fn https_requires_a_fingerprint() {
        assert_eq!(
            build_agent("https://192.168.1.10:7878", None)
                .unwrap_err()
                .code,
            "missing_tls_fingerprint"
        );
        assert!(build_agent("https://192.168.1.10:7878", Some("pas-une-empreinte")).is_err());
    }
}

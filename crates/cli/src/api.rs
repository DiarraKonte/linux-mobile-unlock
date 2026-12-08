use std::{
    fmt,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

use lmu_protocol::wire::AdminResponse;
use serde::{de::DeserializeOwned, Serialize};

pub const DEFAULT_SERVICE_URL: &str = "http://127.0.0.1:7878";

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

pub fn post_json<B: Serialize, R: DeserializeOwned>(
    base_url: &str,
    path: &str,
    body: &B,
) -> Result<R, HttpError> {
    let url = format!("{}{}", base_url.trim_end_matches('/'), path);
    match ureq::post(&url).send_json(body) {
        Ok(response) => response.into_json::<R>().map_err(|error| HttpError {
            status: None,
            code: "invalid_response".to_owned(),
            message: format!("réponse illisible : {error}"),
        }),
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

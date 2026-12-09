mod api;
mod identity;
mod tls;

use std::{
    env, fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::{Parser, Subcommand};
use lmu_protocol::{
    b64_decode, b64_encode, sign_transcript, signature_to_b64,
    wire::{
        AdminRequest, AdminResponse, ChallengeRequest, ChallengeResponse, DeviceInfo,
        IdentityResponse, VerificationResponse, VerifyRequest,
    },
    Transcript,
};
use qrcode::{render::unicode, QrCode};

use identity::{create_identity, load_identity};

#[derive(Parser)]
#[command(
    name = "lmu-cli",
    version,
    about = "Association QR et diagnostic local — le déverrouillage réel passe par PAM"
)]
struct Cli {
    #[arg(long, global = true, env = "LMU_STATE_DIR", value_name = "DIR")]
    state_dir: Option<PathBuf>,

    #[arg(long, global = true, env = "LMU_RUNTIME_DIR", value_name = "DIR")]
    runtime_dir: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        env = "LMU_SERVICE_URL",
        default_value = api::DEFAULT_SERVICE_URL
    )]
    service: String,

    /// Empreinte SHA-256 du certificat TLS, indispensable en HTTPS.
    #[arg(long, global = true, env = "LMU_TLS_FINGERPRINT", value_name = "HEX")]
    tls_fingerprint: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Génère une identité de test et sa clé privée (fichier 0600)
    Keygen {
        name: String,
        #[arg(long)]
        force: bool,
    },
    /// Enregistre la clé publique côté service (socket local uniquement)
    Enroll {
        name: String,
        #[arg(long)]
        label: Option<String>,
    },
    /// Liste les appareils enregistrés dans le service
    List,
    /// Révoque un appareil (nom local ou identifiant)
    Revoke {
        #[arg(long, conflicts_with = "device_id")]
        name: Option<String>,
        #[arg(long)]
        device_id: Option<String>,
    },
    /// Demande un challenge et l'écrit dans un fichier JSON
    Challenge {
        name: String,
        target: String,
        #[arg(long, default_value = "challenge.json")]
        out: PathBuf,
    },
    /// Signe le challenge avec la clé de test et envoie la signature
    Respond {
        name: String,
        #[arg(long, default_value = "challenge.json")]
        challenge: PathBuf,
        /// Cible explicitement attendue (recommandé ; vérifiée avant signature)
        #[arg(long)]
        target: Option<String>,
    },
    /// Génère et conserve l'identité TLS du PC (certificat auto-signé P-256)
    TlsInit {
        #[arg(long)]
        force: bool,
    },
    /// Affiche le certificat, son empreinte SHA-256 et les adresses locales
    TlsShow,
    /// Teste la connexion HTTPS épinglée et lit l'identité du service
    TlsProbe,
    /// Enregistre la clé publique d'un téléphone, sans clé privée
    EnrollPublicKey {
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        label: Option<String>,
    },
    /// Ouvre une association temporaire et affiche un QR code local
    Pair {
        /// Affiche le QR puis quitte sans attendre le téléphone
        #[arg(long)]
        no_wait: bool,
    },
}

enum CliError {
    Error(String),
    Refused,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Refused) => ExitCode::from(2),
        Err(CliError::Error(message)) => {
            eprintln!("erreur : {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), CliError> {
    let Cli {
        state_dir,
        runtime_dir,
        service,
        tls_fingerprint,
        command,
    } = cli;
    let state_dir = state_dir.unwrap_or_else(default_state_dir);
    let runtime_dir = runtime_dir.unwrap_or_else(default_runtime_dir);

    match command {
        Command::Keygen { name, force } => {
            let (identity, path) =
                create_identity(&state_dir, &name, force).map_err(CliError::Error)?;
            println!("Identité de test créée");
            println!("  nom        : {}", identity.name);
            println!("  appareil   : {}", identity.device_id);
            println!("  empreinte  : {}", identity.fingerprint());
            println!(
                "  clé privée : {} (0600 — ne jamais versionner)",
                path.display()
            );
            println!();
            if force {
                println!(
                    "Attention : si l'ancienne clé était enregistrée, son appareil reste actif ;\n\
                     le révoquer avec `lmu-cli list` puis `lmu-cli revoke --device-id …`."
                );
            }
            println!("Étape suivante : lmu-cli enroll {}", identity.name);
            Ok(())
        }

        Command::Enroll { name, label } => {
            let identity = load_identity(&state_dir, &name).map_err(CliError::Error)?;
            let reply = api::admin_call(
                &runtime_dir,
                &AdminRequest::Enroll {
                    public_key: identity.public_key_b64(),
                    label,
                },
            )
            .map_err(CliError::Error)?;
            let device = device_from(reply)?;
            if device.device_id != identity.device_id {
                return Err(CliError::Error(
                    "le service a dérivé un identifiant différent de la clé locale".to_owned(),
                ));
            }
            println!("Clé publique enregistrée par commande locale (pas par le réseau)");
            println!("  appareil   : {}", device.device_id);
            println!("  empreinte  : {}", device.fingerprint);
            println!("  libellé    : {}", device.label.as_deref().unwrap_or("-"));
            println!("  enregistré : {} (Unix)", device.enrolled_at);
            println!(
                "  clé publique (préfixe) : {}…",
                prefix(&device.public_key, 16)
            );
            println!();
            println!(
                "Étape suivante : lmu-cli challenge {} demo-lock-1",
                identity.name
            );
            Ok(())
        }

        Command::List => {
            let reply =
                api::admin_call(&runtime_dir, &AdminRequest::List).map_err(CliError::Error)?;
            if !reply.ok {
                return Err(CliError::Error(admin_error(&reply)));
            }
            let devices = reply.devices.unwrap_or_default();
            if devices.is_empty() {
                println!("Aucun appareil enregistré.");
                return Ok(());
            }
            println!(
                "{:<20} {:<22} {:<10} LIBELLÉ",
                "APPAREIL", "EMPREINTE", "ÉTAT"
            );
            for device in devices {
                let short = device
                    .fingerprint
                    .split(':')
                    .take(4)
                    .collect::<Vec<_>>()
                    .join(":");
                let state = if device.revoked_at.is_some() {
                    "révoqué"
                } else {
                    "actif"
                };
                println!(
                    "{:<20} {:<22} {:<10} {}",
                    device.device_id,
                    format!("{short}:…"),
                    state,
                    device.label.as_deref().unwrap_or("-")
                );
            }
            Ok(())
        }

        Command::Revoke { name, device_id } => {
            let device_id = match (name, device_id) {
                (Some(name), None) => {
                    load_identity(&state_dir, &name)
                        .map_err(CliError::Error)?
                        .device_id
                }
                (None, Some(device_id)) => device_id,
                (None, None) => {
                    return Err(CliError::Error("indiquer --name ou --device-id".to_owned()))
                }
                (Some(_), Some(_)) => {
                    return Err(CliError::Error(
                        "--name et --device-id sont exclusifs".to_owned(),
                    ))
                }
            };
            let reply = api::admin_call(
                &runtime_dir,
                &AdminRequest::Revoke {
                    device_id: device_id.clone(),
                },
            )
            .map_err(CliError::Error)?;
            let device = device_from(reply)?;
            println!("Appareil révoqué (commande locale)");
            println!("  appareil : {}", device.device_id);
            println!(
                "  état     : {}",
                if device.revoked_at.is_some() {
                    "révoqué"
                } else {
                    "actif"
                }
            );
            println!();
            println!("Tout challenge émis avant la révocation sera refusé à la vérification.");
            Ok(())
        }

        Command::Challenge { name, target, out } => {
            let identity = load_identity(&state_dir, &name).map_err(CliError::Error)?;
            let request = ChallengeRequest {
                device_id: identity.device_id.clone(),
                target: target.clone(),
            };
            let document: ChallengeResponse = api::post_json(
                &service,
                "/v1/challenges",
                &request,
                tls_fingerprint.as_deref(),
            )
            .map_err(|error| CliError::Error(error.to_string()))?;
            let transcript = b64_decode(&document.transcript_b64)
                .map_err(|error| CliError::Error(format!("transcript invalide : {error}")))?;
            let parsed = Transcript::decode(&transcript)
                .map_err(|error| CliError::Error(format!("transcript illisible : {error}")))?;
            if parsed.device_id != identity.device_id {
                return Err(CliError::Error(
                    "le service a émis un challenge pour un autre appareil".to_owned(),
                ));
            }
            if document.target != target || parsed.target != target {
                return Err(CliError::Error(format!(
                    "le service a émis un challenge pour la cible « {} » au lieu de « {target} »",
                    parsed.target
                )));
            }

            let payload = serde_json::to_vec_pretty(&document)
                .map_err(|error| CliError::Error(error.to_string()))?;
            fs::write(&out, payload).map_err(|error| {
                CliError::Error(format!("écriture {} : {error}", out.display()))
            })?;

            let now = now_secs();
            println!("Challenge émis");
            println!(
                "  protocole   : v{} / purpose={} / {}",
                document.protocol_version, document.purpose, document.signature_algorithm
            );
            println!("  challenge   : {}", document.challenge_id);
            println!("  PC          : {}", document.host_id);
            println!("  appareil    : {}", document.device_id);
            println!("  cible       : {}", document.target);
            println!(
                "  expiration  : {} (dans {} s)",
                document.expires_at,
                document.expires_at.saturating_sub(now)
            );
            println!("  transcript  : {} octets binaires", transcript.len());
            println!(
                "  fichier     : {}",
                fs::canonicalize(&out)
                    .unwrap_or_else(|_| out.clone())
                    .display()
            );
            println!();
            println!(
                "À lancer dans l'autre terminal : lmu-cli respond {} --challenge {} --target {}",
                shell_quote(&identity.name),
                shell_quote(&out.display().to_string()),
                shell_quote(&target)
            );
            Ok(())
        }

        Command::Respond {
            name,
            challenge,
            target,
        } => {
            let identity = load_identity(&state_dir, &name).map_err(CliError::Error)?;
            let raw = fs::read(&challenge).map_err(|error| {
                CliError::Error(format!("lecture {} : {error}", challenge.display()))
            })?;
            let document: ChallengeResponse = serde_json::from_slice(&raw)
                .map_err(|error| CliError::Error(format!("challenge JSON invalide : {error}")))?;
            let transcript = b64_decode(&document.transcript_b64)
                .map_err(|error| CliError::Error(format!("transcript invalide : {error}")))?;
            let parsed = Transcript::decode(&transcript)
                .map_err(|error| CliError::Error(format!("transcript illisible : {error}")))?;
            validate_challenge_document(
                &document,
                &parsed,
                &state_dir,
                &identity.device_id,
                target.as_deref(),
            )?;

            println!("Signature du challenge");
            println!("  challenge   : {}", document.challenge_id);
            println!(
                "  PC          : {}",
                lmu_protocol::hex_encode(&parsed.host_id)
            );
            println!(
                "  appareil    : {} / cible : {}",
                parsed.device_id, parsed.target
            );
            println!("  expiration  : {}", parsed.expires_at);
            let signature = sign_transcript(&identity.signing_key, &transcript);
            let signature_b64 = signature_to_b64(&signature);
            let der_len = b64_decode(&signature_b64).map(|der| der.len()).unwrap_or(0);
            println!(
                "  signature   : {}… ({} octets DER, ECDSA P-256/SHA-256)",
                prefix(&signature_b64, 16),
                der_len
            );

            let result: Result<VerificationResponse, _> = api::post_json(
                &service,
                "/v1/verifications",
                &VerifyRequest {
                    challenge_id: document.challenge_id.clone(),
                    signature: signature_b64.clone(),
                },
                tls_fingerprint.as_deref(),
            );
            match result {
                Ok(authorization) => {
                    if !authorization.authorized {
                        println!("REFUSÉ — le service n'a pas accordé d'autorisation.");
                        return Err(CliError::Refused);
                    }
                    println!();
                    println!("AUTORISATION DE TEST ACCORDÉE");
                    println!("  décision    : {}", authorization.authorization_id);
                    println!("  appareil    : {}", authorization.device_id);
                    println!("  cible       : {}", authorization.target);
                    println!("  décidée à   : {}", authorization.decided_at);
                    println!("  rappel      : aucune session n'a été déverrouillée (jalon 1).");
                    Ok(())
                }
                Err(error) => {
                    println!();
                    if error.status.is_some() {
                        println!("REFUSÉ — {error}");
                        println!("Aucune autorisation accordée ; la session reste verrouillée.");
                        Err(CliError::Refused)
                    } else {
                        // Transport ou réponse illisible : erreur locale, pas
                        // une décision de refus du service (sortie 1).
                        println!("ERREUR — {error}");
                        println!("Aucune autorisation accordée ; la session reste verrouillée.");
                        Err(CliError::Error(error.to_string()))
                    }
                }
            }
        }

        Command::TlsInit { force } => {
            let identity = tls::init_identity(&state_dir, force).map_err(CliError::Error)?;
            println!("Identité TLS du PC");
            println!("  certificat : {}", identity.cert_path.display());
            println!("  clé privée : {} (0600)", identity.key_path.display());
            println!("  empreinte  : {}", identity.fingerprint);
            println!("  algorithme : {}", tls::FINGERPRINT_ALGORITHM);
            println!();
            println!("Transférer l'empreinte par un canal sûr, puis la saisir sur l'iPhone.");
            println!(
                "Lancer le LAN : LMU_LAN=1 LMU_BIND=<adresse-ip>:{} lmu-service",
                configured_port()
            );
            println!("Un renouvellement du certificat exige une nouvelle confirmation.");
            Ok(())
        }

        Command::TlsShow => {
            let identity = tls::load_identity(&state_dir).map_err(CliError::Error)?;
            println!("Identité TLS du PC");
            println!("  certificat : {}", identity.cert_path.display());
            println!("  empreinte  : {}", identity.fingerprint);
            println!("  algorithme : {}", tls::FINGERPRINT_ALGORITHM);
            let host_id = fs::read_to_string(state_dir.join("host_id"))
                .ok()
                .map(|value| value.trim().to_owned());
            println!(
                "  host_id    : {}",
                host_id
                    .as_deref()
                    .unwrap_or("(démarrer le service une fois)")
            );
            for ip in tls::local_ips() {
                println!("  adresse    : {}", SocketAddr::new(ip, configured_port()));
            }
            println!(
                "  test       : LMU_TLS_FINGERPRINT={} \\",
                identity.fingerprint
            );
            println!(
                "               lmu-cli --service https://<ip>:{} tls-probe",
                configured_port()
            );
            Ok(())
        }

        Command::TlsProbe => {
            if !service.starts_with("https://") {
                return Err(CliError::Error(
                    "tls-probe exige une URL https (aucun repli HTTP)".to_owned(),
                ));
            }
            let identity: IdentityResponse =
                api::get_json(&service, "/v1/identity", tls_fingerprint.as_deref())
                    .map_err(|error| CliError::Error(error.to_string()))?;
            println!("Connexion TLS épinglée réussie");
            println!("  service     : {}", service);
            println!("  protocole   : v{}", identity.protocol_version);
            println!("  PC          : {}", identity.host_id);
            println!("  étape       : {}", identity.stage);
            println!("  certificat  : empreinte vérifiée avant la requête");
            Ok(())
        }

        Command::EnrollPublicKey { public_key, label } => {
            let reply = api::admin_call(&runtime_dir, &AdminRequest::Enroll { public_key, label })
                .map_err(CliError::Error)?;
            let device = device_from(reply)?;
            println!("Clé publique du téléphone enregistrée (commande locale)");
            println!("  appareil   : {}", device.device_id);
            println!("  empreinte  : {}", device.fingerprint);
            println!("  libellé    : {}", device.label.as_deref().unwrap_or("-"));
            println!();
            println!("Aucune clé privée n'a été demandée ni transmise.");
            Ok(())
        }

        Command::Pair { no_wait } => pair(&runtime_dir, no_wait),
    }
}

fn pair(runtime_dir: &Path, no_wait: bool) -> Result<(), CliError> {
    let reply =
        api::admin_call(runtime_dir, &AdminRequest::PairingStart).map_err(CliError::Error)?;
    if !reply.ok {
        return Err(CliError::Error(admin_error(&reply)));
    }
    let pairing = reply
        .pairing
        .ok_or_else(|| CliError::Error("réponse admin sans session d'association".to_owned()))?;
    let uri = pairing_uri(&pairing)?;
    let qr = QrCode::new(uri.as_bytes())
        .map_err(|error| CliError::Error(format!("QR code impossible : {error}")))?;
    let rendered = qr.render::<unicode::Dense1x2>().build();

    println!("Association temporaire ouverte par commande locale");
    println!(
        "  PC         : {} ({}:{})",
        pairing.host_name, pairing.host, pairing.port
    );
    println!("  empreinte  : {}", pairing.fingerprint);
    println!("  expiration : {} (Unix)", pairing.expires_at);
    println!();
    println!("Scannez ce QR avec l'application. Le secret reste dans le QR.");
    println!("{rendered}");
    println!();
    if no_wait {
        println!("Association laissée ouverte jusqu'à expiration (mode --no-wait).");
        return Ok(());
    }

    let deadline = Instant::now() + Duration::from_secs(180);
    let mut announced = false;
    loop {
        if Instant::now() >= deadline {
            return Err(CliError::Error(
                "délai d'attente dépassé ; l'association expire côté service".to_owned(),
            ));
        }
        let reply = api::admin_call(
            runtime_dir,
            &AdminRequest::PairingPoll {
                pairing_id: pairing.pairing_id.clone(),
            },
        )
        .map_err(CliError::Error)?;
        if !reply.ok {
            return Err(CliError::Error(admin_error(&reply)));
        }
        let status = reply
            .pairing_status
            .ok_or_else(|| CliError::Error("réponse admin sans état d'association".to_owned()))?;
        match status.state.as_str() {
            "waiting" => {
                if !announced {
                    println!("En attente du téléphone…");
                    announced = true;
                }
                thread::sleep(Duration::from_millis(500));
            }
            "pending_confirmation" => {
                let proposal = status.proposal.as_ref().ok_or_else(|| {
                    CliError::Error("proposition d'association absente".to_owned())
                })?;
                println!();
                println!("Appareil proposé");
                println!("  nom        : {}", proposal.device_name);
                println!("  appareil   : {}", proposal.device_id);
                println!("  empreinte  : {}", proposal.fingerprint);
                println!(
                    "  clé publique (préfixe) : {}…",
                    prefix(&proposal.public_key, 16)
                );
                println!();
                println!(
                    "Ces informations ne prouvent pas seules l'identité. La confiance vient du QR et de cette confirmation locale."
                );
                print!("Confirmer l'association ? [y/N] ");
                std::io::stdout().flush().ok();
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer).map_err(|error| {
                    CliError::Error(format!("lecture de la confirmation : {error}"))
                })?;
                if matches!(
                    answer.trim().to_ascii_lowercase().as_str(),
                    "y" | "yes" | "o" | "oui"
                ) {
                    let reply = api::admin_call(
                        runtime_dir,
                        &AdminRequest::PairingConfirm {
                            pairing_id: pairing.pairing_id.clone(),
                            device_id: proposal.device_id.clone(),
                            fingerprint: proposal.fingerprint.clone(),
                        },
                    )
                    .map_err(CliError::Error)?;
                    let device = device_from(reply)?;
                    println!();
                    println!("Association confirmée localement");
                    println!("  appareil : {}", device.device_id);
                    println!("  libellé  : {}", device.label.as_deref().unwrap_or("-"));
                    println!("  empreinte: {}", device.fingerprint);
                    return Ok(());
                }
                let reply = api::admin_call(
                    runtime_dir,
                    &AdminRequest::PairingDeny {
                        pairing_id: pairing.pairing_id.clone(),
                    },
                )
                .map_err(CliError::Error)?;
                if !reply.ok {
                    return Err(CliError::Error(admin_error(&reply)));
                }
                println!("Association refusée localement.");
                return Err(CliError::Refused);
            }
            "confirmed" => {
                println!("Association déjà confirmée.");
                return Ok(());
            }
            "refused" => {
                println!("Association refusée.");
                return Err(CliError::Refused);
            }
            "expired" => {
                println!("Association expirée.");
                return Err(CliError::Error("association expirée".to_owned()));
            }
            other => {
                return Err(CliError::Error(format!(
                    "état d'association inattendu : {other}"
                )))
            }
        }
    }
}

fn pairing_uri(pairing: &lmu_protocol::wire::PairingStartInfo) -> Result<String, CliError> {
    let mut url = url::Url::parse("lmu://pair")
        .map_err(|error| CliError::Error(format!("URI d'association invalide : {error}")))?;
    url.query_pairs_mut()
        .append_pair("v", "1")
        .append_pair("host", &pairing.host)
        .append_pair("port", &pairing.port.to_string())
        .append_pair("host_id", &pairing.host_id)
        .append_pair("fp", &pairing.fingerprint)
        .append_pair("name", &pairing.host_name)
        .append_pair("pairing_id", &pairing.pairing_id)
        .append_pair("secret", &pairing.secret);
    Ok(url.to_string())
}

fn configured_port() -> u16 {
    env::var("LMU_BIND")
        .ok()
        .and_then(|value| value.parse::<SocketAddr>().ok())
        .map(|address| address.port())
        .unwrap_or(7878)
}

/// Refuse une incohérence avant même de produire une signature. Le service
/// refera ses propres contrôles, mais la CLI ne doit pas signer un fichier
/// challenge modifié ou destiné à un autre PC/appareil.
fn validate_challenge_document(
    document: &ChallengeResponse,
    parsed: &Transcript,
    state_dir: &Path,
    identity_device: &str,
    expected_target: Option<&str>,
) -> Result<(), CliError> {
    let expected_host = fs::read_to_string(state_dir.join("host_id"))
        .map_err(|error| {
            CliError::Error(format!(
                "host_id local introuvable (démarrer le service une fois) : {error}"
            ))
        })?
        .trim()
        .to_ascii_lowercase();
    let challenge_host = document.host_id.replace(':', "").to_ascii_lowercase();
    let transcript_host = lmu_protocol::hex_encode(&parsed.host_id);
    if document.protocol_version != parsed.version {
        return Err(CliError::Error("version JSON incohérente".to_owned()));
    }
    if document.purpose != "unlock" || parsed.purpose != lmu_protocol::Purpose::Unlock {
        return Err(CliError::Error("opération différente de unlock".to_owned()));
    }
    if document.signature_algorithm != "ECDSA_P256_SHA256_DER" {
        return Err(CliError::Error(
            "algorithme de signature inattendu".to_owned(),
        ));
    }
    if document.device_id != parsed.device_id || parsed.device_id != identity_device {
        return Err(CliError::Error(
            "challenge destiné à un autre appareil que la clé locale".to_owned(),
        ));
    }
    if document.target != parsed.target {
        return Err(CliError::Error(
            "cible JSON différente du transcript".to_owned(),
        ));
    }
    if let Some(target) = expected_target {
        if parsed.target != target {
            return Err(CliError::Error(format!(
                "cible du challenge « {} » différente de la cible demandée « {target} »",
                parsed.target
            )));
        }
    }
    if challenge_host != expected_host || transcript_host != expected_host {
        return Err(CliError::Error(
            "challenge destiné à un autre PC que celui de ce state_dir".to_owned(),
        ));
    }
    if document.issued_at != parsed.issued_at || document.expires_at != parsed.expires_at {
        return Err(CliError::Error(
            "dates JSON différentes du transcript".to_owned(),
        ));
    }
    if parsed.issued_at == 0 || parsed.expires_at <= parsed.issued_at {
        return Err(CliError::Error(
            "validité temporelle incohérente".to_owned(),
        ));
    }
    if b64_encode(&parsed.nonce) != document.challenge_id {
        return Err(CliError::Error(
            "challenge_id différent du nonce du transcript".to_owned(),
        ));
    }
    let now = now_secs();
    if parsed.issued_at > now.saturating_add(60) {
        return Err(CliError::Error("challenge émis dans le futur".to_owned()));
    }
    if parsed.expires_at <= now {
        return Err(CliError::Error(
            "challenge expiré avant signature".to_owned(),
        ));
    }
    if parsed.expires_at.saturating_sub(parsed.issued_at) > 300 {
        return Err(CliError::Error(
            "durée de challenge anormale (maximum 300 s)".to_owned(),
        ));
    }
    Ok(())
}

fn device_from(reply: AdminResponse) -> Result<DeviceInfo, CliError> {
    if !reply.ok {
        return Err(CliError::Error(admin_error(&reply)));
    }
    reply
        .device
        .ok_or_else(|| CliError::Error("réponse admin sans appareil".to_owned()))
}

fn admin_error(reply: &AdminResponse) -> String {
    match (&reply.error, &reply.message) {
        (Some(code), Some(message)) => format!("{code} : {message}"),
        (Some(code), None) => code.clone(),
        _ => "échec de la commande d'administration".to_owned(),
    }
}

fn prefix(value: &str, length: usize) -> &str {
    &value[..length.min(value.len())]
}

/// Échappe une valeur pour un copier-coller dans un shell POSIX.
fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._/:@%+".contains(&byte))
    {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn default_state_dir() -> PathBuf {
    if let Some(base) = env::var_os("XDG_STATE_HOME") {
        PathBuf::from(base).join("linux-mobile-unlock")
    } else if let Some(home) = env::var_os("HOME") {
        PathBuf::from(home).join(".local/state/linux-mobile-unlock")
    } else {
        PathBuf::from(".lmu-state")
    }
}

fn default_runtime_dir() -> PathBuf {
    if let Some(base) = env::var_os("XDG_RUNTIME_DIR") {
        PathBuf::from(base).join("linux-mobile-unlock")
    } else {
        env::temp_dir().join(format!("linux-mobile-unlock-{}", unsafe {
            libc::geteuid()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_shell_arguments() {
        assert_eq!(shell_quote("demo-lock-1"), "demo-lock-1");
        assert_eq!(shell_quote("a b;$(x)"), "'a b;$(x)'");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn rejects_a_tampered_challenge_document_before_signing() {
        let directory = tempfile::tempdir().unwrap();
        let host_id = [0x11u8; 16];
        fs::write(
            directory.path().join("host_id"),
            lmu_protocol::hex_encode(&host_id),
        )
        .unwrap();
        let nonce = [0xabu8; 32];
        let issued_at = now_secs();
        let transcript = Transcript::new(
            host_id,
            "dev_test",
            "demo-lock-1",
            nonce,
            issued_at,
            issued_at + 30,
        )
        .unwrap()
        .encode()
        .unwrap();
        let parsed = Transcript::decode(&transcript).unwrap();
        let document = ChallengeResponse {
            protocol_version: 1,
            challenge_id: b64_encode(&nonce),
            transcript_b64: b64_encode(&transcript),
            host_id: lmu_protocol::hex_encode(&host_id),
            device_id: "dev_test".to_owned(),
            purpose: "unlock".to_owned(),
            target: "demo-lock-1".to_owned(),
            issued_at,
            expires_at: issued_at + 30,
            signature_algorithm: "ECDSA_P256_SHA256_DER".to_owned(),
        };
        assert!(validate_challenge_document(
            &document,
            &parsed,
            directory.path(),
            "dev_test",
            Some("demo-lock-1")
        )
        .is_ok());

        let mut tampered = document.clone();
        tampered.target = "autre-cible".to_owned();
        assert!(validate_challenge_document(
            &tampered,
            &parsed,
            directory.path(),
            "dev_test",
            Some("demo-lock-1")
        )
        .is_err());
    }
}

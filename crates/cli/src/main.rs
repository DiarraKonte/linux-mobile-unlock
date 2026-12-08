mod api;
mod identity;

use std::{
    env, fs,
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::{Parser, Subcommand};
use lmu_protocol::{
    b64_decode, sign_transcript, signature_to_b64,
    wire::{
        AdminRequest, AdminResponse, ChallengeRequest, ChallengeResponse, DeviceInfo,
        VerificationResponse, VerifyRequest,
    },
    Transcript,
};

use identity::{create_identity, load_identity};

#[derive(Parser)]
#[command(
    name = "lmu-cli",
    version,
    about = "Téléphone simulé du jalon 1 — autorisation de test, aucun déverrouillage réel"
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
            let document: ChallengeResponse = api::post_json(&service, "/v1/challenges", &request)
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
                "À lancer dans l'autre terminal : lmu-cli respond {} --challenge {}",
                identity.name,
                out.display()
            );
            Ok(())
        }

        Command::Respond { name, challenge } => {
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
            if parsed.device_id != identity.device_id {
                eprintln!(
                    "attention : ce challenge vise {} mais la clé utilisée est {}",
                    parsed.device_id, identity.device_id
                );
            }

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
    }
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

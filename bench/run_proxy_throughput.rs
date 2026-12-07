---
[package]
edition = "2024"

[dependencies]
anyhow = "1"
base64 = "0.22"
same-file = "1"
clap = { version = "4", features = ["derive"] }
ml-kem = "0.3"
rand = "0.9"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
serde_yaml = { package = "yaml_serde", version = "0.10" }
tempfile = "3"
uuid = { version = "1", features = ["v4"] }
x25519-dalek = { version = "2", features = ["static_secrets"] }
---
mod benchmark_process;
mod throughput_fixtures;

use anyhow::{Context, Result, bail, ensure};
use benchmark_process::{Running, checked, wait_for_ports};
use clap::Parser;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{Read, Seek, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use throughput_fixtures::{Bindings, Bridge, render, servers};
use uuid::Uuid;

#[derive(Parser)]
#[command(
    about = "Measure receiver throughput through the same named tunnels on both \
             cores"
)]
struct Args {
    #[arg(long)]
    clash_rs: PathBuf,
    #[arg(long)]
    mihomo: PathBuf,
    #[arg(long, default_value = "throughput-results.json")]
    output: PathBuf,
    #[arg(long,default_value_t=5,value_parser=clap::value_parser!(u32).range(1..))]
    duration: u32,
    #[arg(long,default_value_t=3,value_parser=clap::value_parser!(u32).range(1..))]
    runs: u32,
    #[arg(long)]
    case: Vec<String>,
}

#[derive(Deserialize)]
struct Listener {
    proxy: String,
    listen: String,
    port: u16,
}

/// Cases only clash-rs implements. Mihomo has no Juicity outbound, so a
/// config containing one fails its parse; mihomo is handed a config with
/// these cases removed, and the formatter renders their Mihomo column as
/// a dash (see `format_throughput.rs` CLASH_ONLY_PROTOCOLS).
const CLASH_ONLY: &[&str] = &["juicity-plain"];

/// VLESS Encryption key material, generated fresh for every benchmark run
/// and never committed: one X25519 keypair and one ML-KEM-768 keypair.
/// The client `encryption:` string carries the two public keys, the server
/// `decryption:` string the two private keys, in the same order, with the
/// default padding. The X25519 private key is clamped like mihomo's
/// `GenX25519`, so the stored private key matches the public key derived
/// from it; the ML-KEM seed is the 64-byte decapsulation seed.
fn vless_encryption_keypair() -> Result<(String, String)> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ml_kem::{DecapsulationKey, KeyExport, MlKem768};
    use rand::{TryRngCore, rngs::OsRng};
    use x25519_dalek::{PublicKey, StaticSecret};

    const PADDING: &str = "100-111-1111.75-0-111.50-0-3333";
    let mut rng = OsRng;
    let mut x25519_private = [0u8; 32];
    rng.try_fill_bytes(&mut x25519_private)?;
    x25519_private[0] &= 248;
    x25519_private[31] &= 127;
    x25519_private[31] |= 64;
    let x25519_public =
        *PublicKey::from(&StaticSecret::from(x25519_private)).as_bytes();
    let mut mlkem_seed = [0u8; 64];
    rng.try_fill_bytes(&mut mlkem_seed)?;
    let mlkem_dk = DecapsulationKey::<MlKem768>::from_seed(mlkem_seed.into());
    let mlkem_ek = mlkem_dk.encapsulation_key().to_bytes();
    let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    let encryption = format!(
        "mlkem768x25519plus.native.1rtt.{PADDING}.{}.{}",
        b64(&x25519_public),
        b64(mlkem_ek.as_slice()),
    );
    let decryption = format!(
        "mlkem768x25519plus.native.600s.{PADDING}.{}.{}",
        b64(&x25519_private),
        b64(&mlkem_seed),
    );
    Ok((encryption, decryption))
}

/// A copy of the rendered template with the clash-rs-only cases removed,
/// for the reference core (mihomo) to load.
fn mihomo_config(template: &Value) -> Result<Value> {
    let mut mihomo = template.clone();
    for (field, key) in [("listeners", "proxy"), ("proxies", "name")] {
        let entries = mihomo[field]
            .as_array_mut()
            .context("invalid proxy template")?;
        entries
            .retain(|e| !CLASH_ONLY.contains(&e[key].as_str().unwrap_or_default()));
    }
    Ok(mihomo)
}

fn config(selected: &[String]) -> Result<Value> {
    let mut config: Value =
        serde_yaml::from_str(include_str!("proxy-throughput.yaml"))?;
    for (field, key) in [("listeners", "proxy"), ("proxies", "name")] {
        let entries = config[field]
            .as_array_mut()
            .context("invalid proxy template")?;
        for case in selected {
            ensure!(
                entries.iter().any(|e| e[key] == *case),
                "unknown case {case}"
            );
        }
        if !selected.is_empty() {
            entries.retain(|e| selected.iter().any(|case| e[key] == *case));
        }
    }
    Ok(config)
}

fn receiver_mbps(
    client: &Value,
    server: &Value,
    peer: &str,
    reverse: bool,
) -> Result<f64> {
    if let Some(error) = client["error"].as_str() {
        bail!("iperf3 client: {error}")
    }
    if let Some(error) = server["error"].as_str() {
        ensure!(
            error == "the client has unexpectedly closed the connection",
            "iperf3 server: {error}"
        );
    }
    let streams = server["start"]["connected"]
        .as_array()
        .context("missing iperf3 server streams")?;
    ensure!(
        !streams.is_empty() && streams.iter().all(|s| s["remote_host"] == peer),
        "expected server connections from {peer}, got {streams:?}"
    );
    ensure!(
        client["end"]["sum_received"]["bytes"].as_u64().unwrap_or(0) > 0,
        "client reported no received data"
    );
    let rx = &(if reverse { client } else { server })["end"]["sum_received"];
    let bps = rx["bits_per_second"]
        .as_f64()
        .context("missing receiver throughput")?;
    ensure!(
        bps.is_finite() && bps > 0. && rx["bytes"].as_u64().unwrap_or(0) > 0,
        "invalid receiver result {rx}"
    );
    Ok(bps / 1e6)
}

fn measure(
    listener: &Listener,
    gateway: &str,
    peer: &str,
    duration: u32,
    reverse: bool,
) -> Result<f64> {
    let mut output = tempfile::tempfile()?;
    let mut meter = Running(
        Command::new("iperf3")
            .args([
                "-4", "-s", "-1", "-J", "-i", "0", "-B", gateway, "-p", "5201",
            ])
            .stdout(output.try_clone()?)
            .spawn()?,
    );
    wait_for_ports(&mut meter.0, &HashSet::from([5201]))?;
    let mut cmd = Command::new("timeout");
    cmd.arg((u64::from(duration) + 30).to_string()).args([
        "iperf3",
        "-4",
        "-J",
        "-i",
        "0",
        "-c",
        &listener.listen,
        "-p",
        &listener.port.to_string(),
        "-t",
        &duration.to_string(),
    ]);
    if reverse {
        cmd.arg("-R");
    }
    let run = cmd.output()?;
    let client: Value = serde_json::from_slice(&run.stdout).with_context(|| {
        format!(
            "iperf3 client {}: {}",
            run.status,
            String::from_utf8_lossy(&run.stderr)
        )
    })?;
    if let Some(error) = client["error"].as_str() {
        bail!("iperf3 client: {error}");
    }
    ensure!(
        run.status.success(),
        "iperf3 client exited with {}",
        run.status
    );
    let until = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = meter.0.try_wait()? {
            break status;
        }
        ensure!(
            Instant::now() < until,
            "timed out waiting for iperf3 server"
        );
        thread::sleep(Duration::from_millis(50));
    };
    output.rewind()?;
    let mut data = Vec::new();
    output.read_to_end(&mut data)?;
    let server: Value = serde_json::from_slice(&data)?;
    ensure!(
        status.success() || server["error"].is_string(),
        "iperf3 server exited with {status}"
    );
    receiver_mbps(&client, &server, peer, reverse)
}

fn statistics(mut samples: Vec<f64>) -> (f64, f64) {
    samples.sort_by(f64::total_cmp);
    let n = samples.len();
    let center = (samples[(n - 1) / 2] + samples[n / 2]) / 2.;
    let mean = samples.iter().sum::<f64>() / n as f64;
    let sd = if n > 1 {
        (samples.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1) as f64)
            .sqrt()
    } else {
        0.
    };
    (center, sd)
}

struct Suite<'a> {
    args: &'a Args,
    config: PathBuf,
    config_mihomo: PathBuf,
    listeners: Vec<Listener>,
    peers: HashMap<String, String>,
    gateway: String,
}
impl Suite<'_> {
    fn listeners_for(&self, core: &str) -> Vec<&Listener> {
        self.listeners
            .iter()
            .filter(|l| {
                core == "clash-rs" || !CLASH_ONLY.contains(&l.proxy.as_str())
            })
            .collect()
    }

    fn case(
        &self,
        listener: &Listener,
        core: &str,
        log: &mut File,
    ) -> Result<Value> {
        let label = &listener.proxy;
        let peer = self.peers.get(label).context("missing iperf3 peer")?;
        let mut row = json!({"core":core,"label":label,"duration_seconds":self.args.duration,"runs":self.args.runs});
        if label.ends_with("-netem") {
            row["netem"] = json!("50ms 1%loss");
        }
        for (direction, reverse) in [("upload", false), ("download", true)] {
            let mut samples = Vec::new();
            for _ in 0..self.args.runs {
                let take = || {
                    measure(
                        listener,
                        &self.gateway,
                        peer,
                        self.args.duration,
                        reverse,
                    )
                };
                let sample = match take() {
                    Ok(rate) => rate,
                    Err(err) => {
                        writeln!(
                            log,
                            "{label} {direction}: retrying failed sample ({err:#})"
                        )?;
                        thread::sleep(Duration::from_secs(1));
                        take().context(direction)?
                    }
                };
                samples.push(sample);
            }
            let (median, sd) = statistics(samples);
            row[format!("{direction}_mbps")] = json!(median);
            row[format!("{direction}_stdev_mbps")] = json!(sd);
        }
        Ok(row)
    }

    fn run(&self, core: &str, binary: &Path, results: &mut File) -> Result<()> {
        let mut log = File::create(
            self.args
                .output
                .with_file_name(format!("throughput-{core}.log")),
        )?;
        let home = self.config.with_file_name(core);
        fs::create_dir(&home)?;
        let listeners = self.listeners_for(core);
        let config = if core == "mihomo" {
            &self.config_mihomo
        } else {
            &self.config
        };
        let mut child = Running(
            Command::new(binary)
                .arg("-d")
                .arg(&home)
                .arg(if core == "mihomo" { "-f" } else { "-c" })
                .arg(config)
                .stdout(log.try_clone()?)
                .stderr(log.try_clone()?)
                .spawn()?,
        );
        wait_for_ports(&mut child.0, &listeners.iter().map(|l| l.port).collect())?;
        let mut failed = Vec::new();
        for listener in &listeners {
            let label = &listener.proxy;
            let message = match self.case(listener, core, &mut log) {
                Ok(row) => {
                    writeln!(results, "{row}")?;
                    format!(
                        "upload {}, download {} Mbps",
                        row["upload_mbps"], row["download_mbps"]
                    )
                }
                Err(e) => {
                    failed.push(label);
                    format!("FAILED: {e:#}")
                }
            };
            println!("{core}/{label}: {message}");
            writeln!(log, "{label}: {message}")?;
        }
        ensure!(failed.is_empty(), "failed cases: {failed:?}");
        Ok(())
    }
}

fn wait_for_ssh(config: &Value) -> Result<()> {
    let mut checked = HashSet::new();
    for p in config["proxies"]
        .as_array()
        .context("missing proxies")?
        .iter()
        .filter(|p| p["type"] == "ssh")
    {
        let addr: SocketAddr = format!(
            "{}:{}",
            p["server"].as_str().context("missing server")?,
            p["port"]
        )
        .parse()?;
        if checked.insert(addr) {
            let until = Instant::now() + Duration::from_secs(30);
            while TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err()
            {
                ensure!(
                    Instant::now() < until,
                    "SSH fixture did not start at {addr}"
                );
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Ok(())
}

fn open_results(path: &Path) -> Result<File> {
    const LOGS: [&str; 3] = [
        "throughput-servers.log",
        "throughput-clash-rs.log",
        "throughput-mihomo.log",
    ];
    for name in LOGS {
        ensure!(path != path.with_file_name(name), "output overlaps {name}");
    }
    // Open without truncation so existing hard links and symlinks can be
    // checked.
    let file = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    for name in LOGS {
        let log = path.with_file_name(name);
        if log.try_exists()? {
            ensure!(
                !same_file::is_same_file(path, &log)?,
                "output overlaps {name}"
            );
        }
    }
    file.set_len(0)?;
    Ok(file)
}

/// Build the juicity reference-server image on demand.
///
/// No published juicity image is pinned, so the image is built from a
/// pinned juicity/juicity commit. This lives in the runner (not the
/// workflow) so the bench stays self-contained: pushing workflow files
/// needs a token with the `workflow` scope.
const JUICITY_IMAGE: &str = "juicity-bench:latest";
const JUICITY_COMMIT: &str = "412dbe43e091788c5464eb2d6e9c169bdf39f19c";

fn ensure_juicity_image(engine: &str, workdir: &Path) -> Result<()> {
    let probe = Command::new(engine)
        .args(["image", "inspect", JUICITY_IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if matches!(probe, Ok(status) if status.success()) {
        return Ok(());
    }
    println!("Building {JUICITY_IMAGE} from juicity/juicity@{JUICITY_COMMIT}");
    // NOTE: do not clone into `workdir/juicity` — Bridge::start creates a
    // per-server config dir `tmp/<server-name>`, and the juicity server is
    // also named `juicity`, so `create_dir` would fail with EEXIST.
    let src = workdir.join("juicity-src");
    let src = src.to_str().context("invalid juicity path")?;
    if !Path::new(src).join(".git").exists() {
        checked("git", &["clone", "https://github.com/juicity/juicity", src])?;
    }
    checked("git", &["-C", src, "checkout", JUICITY_COMMIT])?;
    checked(engine, &["build", "-t", JUICITY_IMAGE, src])?;
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let mut template = config(&args.case)?;
    let mut results = open_results(&args.output)?;
    let tmp = tempfile::tempdir()?;
    let key = tmp.path().join("id_ed25519");
    checked(
        "ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            key.to_str().context("invalid identity path")?,
        ],
    )?;
    let sshd = fs::read_to_string(
        "clash-bin/tests/data/config/ssh/ssh_host_keys/sshd_config",
    )?
    .replace("PasswordAuthentication no", "PasswordAuthentication yes");
    // Fresh VLESS Encryption key material for this run (never committed):
    // the client `encryption:` string and the matching server
    // `decryption:` string for the xray fixture.
    let (vless_encryption, vless_decryption) = vless_encryption_keypair()?;
    let mut bindings = Bindings::from([
        ("$uuid".into(), Uuid::new_v4().to_string()),
        ("$password".into(), Uuid::new_v4().simple().to_string()),
        ("$ssh_private_key".into(), fs::read_to_string(&key)?),
        (
            "$public_key".into(),
            fs::read_to_string(key.with_extension("pub"))?.trim().into(),
        ),
        (
            "$sshd_config".into(),
            format!("{sshd}\nClientAliveInterval 2\n"),
        ),
        ("$vless_encryption".into(), vless_encryption),
        ("$vless_decryption".into(), vless_decryption),
    ]);
    let fixtures = servers(&bindings)?;
    let mut required = HashSet::new();
    let mut peers = HashMap::new();
    for proxy in template["proxies"].as_array().context("missing proxies")? {
        let backend = proxy["server"]
            .as_str()
            .and_then(|s| s.strip_prefix("$docker."))
            .context("invalid server binding")?;
        let server = fixtures
            .iter()
            .find(|s| s.name == backend)
            .with_context(|| format!("missing fixture {backend}"))?;
        let egress = server.egress.as_deref().unwrap_or(backend);
        required.extend([backend.to_owned(), egress.to_owned()]);
        peers.insert(
            proxy["name"]
                .as_str()
                .context("missing proxy name")?
                .to_owned(),
            egress.to_owned(),
        );
    }
    if required.contains("juicity") {
        let engine =
            std::env::var("CONTAINER_ENGINE").unwrap_or_else(|_| "docker".into());
        ensure_juicity_image(&engine, tmp.path())?;
    }
    let mut bridge = Bridge::create(File::create(
        args.output.with_file_name("throughput-servers.log"),
    )?)?;
    let mut gateway = None;
    for server in fixtures.into_iter().filter(|s| required.contains(&s.name)) {
        let binding = format!("$docker.{}", server.name);
        println!("Starting {}", server.name);
        let (ip, gw) = bridge.start(tmp.path(), server)?;
        bindings.insert(binding, ip);
        gateway = Some(gw);
    }
    let gateway = gateway.context("no selected servers")?;
    for name in peers.values_mut() {
        *name = bindings
            .get(&format!("$docker.{name}"))
            .context("missing egress")?
            .clone();
    }
    bindings.insert("$iperf3_target".into(), format!("{gateway}:5201"));
    render(&mut template, &bindings)?;
    wait_for_ssh(&template)?;
    let path = tmp.path().join("config.yaml");
    fs::write(&path, serde_yaml::to_string(&template)?)?;
    let mihomo_path = tmp.path().join("config-mihomo.yaml");
    fs::write(
        &mihomo_path,
        serde_yaml::to_string(&mihomo_config(&template)?)?,
    )?;
    let listeners = serde_json::from_value(template["listeners"].take())?;
    let suite = Suite {
        args: &args,
        gateway,
        peers,
        listeners,
        config: path,
        config_mihomo: mihomo_path,
    };
    let mut errors = Vec::new();
    for (core, binary) in [("clash-rs", &args.clash_rs), ("mihomo", &args.mihomo)] {
        if let Err(e) = suite.run(core, binary, &mut results) {
            eprintln!("{core}: {e:#}");
            errors.push(core);
        }
    }
    ensure!(
        errors.is_empty(),
        "failed benchmarks: {}",
        errors.join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn results_do_not_truncate_a_log_alias() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let log = dir.path().join("throughput-clash-rs.log");
        let alias = dir.path().join("results.json");
        fs::write(&log, "existing log")?;
        fs::hard_link(&log, &alias)?;
        assert!(open_results(&log).is_err());
        assert!(open_results(&alias).is_err());
        assert_eq!(fs::read_to_string(&log)?, "existing log");
        Ok(())
    }

    #[test]
    fn matches_all_listeners_and_egress() -> Result<()> {
        let mut cfg = config(&[])?;
        let mut bindings = Bindings::from_iter(
            [
                "$uuid",
                "$password",
                "$public_key",
                "$sshd_config",
                "$iperf3_target",
                "$ssh_private_key",
                "$vless_encryption",
                "$vless_decryption",
            ]
            .map(|s| (s.into(), format!("line one\n{s}: true"))),
        );
        let fixtures = servers(&bindings)?;
        for (index, s) in fixtures.iter().enumerate() {
            bindings
                .insert(format!("$docker.{}", s.name), format!("192.0.2.{index}"));
        }
        let listeners: Vec<Listener> =
            serde_json::from_value(cfg["listeners"].clone())?;
        let labels: HashSet<_> =
            listeners.iter().map(|l| l.proxy.as_str()).collect();
        assert_eq!(listeners.len(), 34);
        assert_eq!(labels.len(), listeners.len());
        assert!(labels.contains("shadowquic-plain"));
        assert!(labels.contains("shadowquic-plain-netem"));
        assert!(!labels.contains("shadowquic-over-stream"));
        assert!(labels.contains("juicity-plain"));
        assert!(labels.contains("vless-encryption"));
        assert_eq!(
            listeners
                .iter()
                .map(|l| l.port)
                .collect::<HashSet<_>>()
                .len(),
            listeners.len()
        );
        let proxies = cfg["proxies"].as_array().unwrap();
        assert_eq!(proxies.len(), listeners.len());
        assert_eq!(
            labels,
            proxies
                .iter()
                .map(|p| p["name"].as_str().unwrap())
                .collect()
        );
        for p in proxies {
            let s = fixtures
                .iter()
                .find(|s| format!("$docker.{}", s.name) == p["server"])
                .unwrap();
            assert_eq!(s.netem, p["name"].as_str().unwrap().ends_with("-netem"));
            assert!(
                s.egress
                    .as_ref()
                    .is_none_or(|name| fixtures.iter().any(|s| s.name == *name))
            );
        }
        assert!(render(&mut cfg.clone(), &Bindings::new()).is_err());
        render(&mut cfg, &bindings)?;
        let decoded: Value = serde_yaml::from_str(&serde_yaml::to_string(&cfg)?)?;
        assert_eq!(cfg, decoded);
        // The reference core gets the same config minus the clash-rs-only
        // cases, so it never has to parse an unknown proxy type.
        let mihomo = mihomo_config(&cfg)?;
        assert_eq!(mihomo["listeners"].as_array().unwrap().len(), 33);
        assert_eq!(mihomo["proxies"].as_array().unwrap().len(), 33);
        assert!(
            mihomo["listeners"]
                .as_array()
                .unwrap()
                .iter()
                .all(|l| l["proxy"] != "juicity-plain")
        );
        assert!(
            mihomo["proxies"]
                .as_array()
                .unwrap()
                .iter()
                .all(|p| p["name"] != "juicity-plain")
        );
        assert!(
            mihomo["proxies"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "vless-encryption")
        );
        assert!(
            cfg["listeners"]
                .as_array()
                .unwrap()
                .iter()
                .all(|l| l["target"] == bindings["$iperf3_target"]
                    && l["type"] == "tunnel")
        );
        let one = config(&["tuic-cubic".into()])?;
        assert_eq!(one["listeners"].as_array().unwrap().len(), 1);
        assert_eq!(one["proxies"][0]["congestion-controller"], "cubic");
        assert!(config(&["typo".into()]).is_err());
        Ok(())
    }
    #[test]
    fn vless_encryption_keypair_round_trips() -> Result<()> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use ml_kem::{DecapsulationKey, KeyExport, MlKem768};
        use x25519_dalek::{PublicKey, StaticSecret};
        let (encryption, decryption) = vless_encryption_keypair()?;
        let enc: Vec<&str> = encryption.split('.').collect();
        let dec: Vec<&str> = decryption.split('.').collect();
        // scheme.mode.rtt + 3 padding segments + X25519 key + ML-KEM key.
        assert_eq!(enc.len(), 8);
        assert_eq!(dec.len(), 8);
        assert_eq!(&enc[..3], ["mlkem768x25519plus", "native", "1rtt"]);
        assert_eq!(&dec[..3], ["mlkem768x25519plus", "native", "600s"]);
        assert_eq!(enc[3..6], dec[3..6]);
        let decode = |s: &str| URL_SAFE_NO_PAD.decode(s).unwrap();
        let x_pub = decode(enc[6]);
        let x_priv = decode(dec[6]);
        assert_eq!(x_pub.len(), 32);
        assert_eq!(x_priv.len(), 32);
        let mut pub_bytes = [0u8; 32];
        pub_bytes.copy_from_slice(&x_pub);
        let mut priv_bytes = [0u8; 32];
        priv_bytes.copy_from_slice(&x_priv);
        assert_eq!(
            PublicKey::from(&StaticSecret::from(priv_bytes)).to_bytes(),
            pub_bytes
        );
        let ek = decode(enc[7]);
        let seed = decode(dec[7]);
        assert_eq!(ek.len(), 1184);
        assert_eq!(seed.len(), 64);
        let mut seed_bytes = [0u8; 64];
        seed_bytes.copy_from_slice(&seed);
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed_bytes.into());
        assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), ek.as_slice());
        Ok(())
    }
    #[test]
    fn verifies_iperf_receiver_and_peer() -> Result<()> {
        let mut s = json!({"start":{"connected":[{"remote_host":"192.0.2.3"}]},"end":{"sum_received":{"bytes":4,"bits_per_second":12500000}}});
        let mut c =
            json!({"end":{"sum_received":{"bytes":8,"bits_per_second":25000000}}});
        assert_eq!(receiver_mbps(&c, &s, "192.0.2.3", false)?, 12.5);
        assert_eq!(receiver_mbps(&c, &s, "192.0.2.3", true)?, 25.);
        s["error"] = json!("the client has unexpectedly closed the connection");
        assert_eq!(receiver_mbps(&c, &s, "192.0.2.3", false)?, 12.5);
        assert!(receiver_mbps(&c, &s, "192.0.2.2", false).is_err());
        c["error"] = json!("control socket closed");
        assert!(receiver_mbps(&c, &s, "192.0.2.3", true).is_err());
        assert_eq!(statistics(vec![3., 1., 2.]), (2., 1.));
        Ok(())
    }
}

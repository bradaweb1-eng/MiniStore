"""Add MiniStore to iLoader's existing encrypted signing-identity handoff."""

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import urllib.request

ILOADER_REVISION = "7364ae6571e8902f0b3c5a5540a655c6b4485f0f"
ISIDELOAD_SHA256 = "7cab6348bffd8f32c9358b80c8723bc1da45ad97b0c1f30a1533ade22d4d9496"


def replace(path, old, new):
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise SystemExit(f"Unexpected upstream source in {path.name}")
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


def prepare(root, crate_archive):
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    if sha != ILOADER_REVISION:
        raise SystemExit("Unexpected iLoader source revision")
    if hashlib.sha256(crate_archive).hexdigest() != ISIDELOAD_SHA256:
        raise SystemExit("Unexpected isideload crate checksum")
    backend = root / "src-tauri"
    vendor = backend / "vendor"
    with tarfile.open(fileobj=io.BytesIO(crate_archive), mode="r:gz") as archive:
        archive.extractall(vendor, filter="data")
    source = vendor / "isideload-0.5.2/src/sideload"

    application = source / "application.rs"
    replace(application, '            "com.SideStore.SideStore" => Some(SpecialApp::SideStore),',
            '            "com.SideStore.SideStore" => Some(SpecialApp::SideStore),\n'
            '            "com.bradaweb1.MiniStore" => Some(SpecialApp::MiniStore),')
    replace(application, '                | SpecialApp::SideStore\n',
            '                | SpecialApp::SideStore\n                | SpecialApp::MiniStore\n')
    replace(application, '    SideStore,\n', '    SideStore,\n    MiniStore,\n')
    replace(application, '            SpecialApp::SideStore => write!(f, "SideStore"),',
            '            SpecialApp::SideStore => write!(f, "SideStore"),\n'
            '            SpecialApp::MiniStore => write!(f, "MiniStore"),')

    identity = source / "cert_identity.rs"
    marker = "    pub async fn retrieve<C: MaxCertsCallback>("
    replace(identity, marker, '''    /// Resolve the existing iLoader identity without generating a key or changing the portal.
    pub async fn retrieve_existing(
        machine_name: &str,
        apple_email: &str,
        developer_session: &mut DeveloperSession,
        team: &DeveloperTeam,
        storage: &dyn SideloadingStorage,
    ) -> Result<Self, Report> {
        let email_hash = hex::encode(Sha256::digest(apple_email.as_bytes()));
        let Some(bytes) = storage.retrieve_data(&format!("{}/key", email_hash))? else {
            bail!("No existing iLoader signing key for this account on this computer");
        };
        let private_key = RsaPrivateKey::from_pkcs8_der(&bytes)?;
        let Some((cert, certificate)) = Self::find_matching(&private_key, machine_name, developer_session, team).await? else {
            bail!("No existing development certificate matches the local iLoader key and selected team");
        };
        let machine_id = cert.machine_id.filter(|id| !id.trim().is_empty())
            .ok_or_else(|| report!("The existing certificate has no password for the encrypted handoff"))?;
        Ok(Self {
            machine_id,
            machine_name: cert.machine_name.unwrap_or_default(),
            private_key,
            certificate,
        })
    }

''' + marker)

    sideloader = source / "sideloader.rs"
    original = '''        let cert_identity = CertificateIdentity::retrieve(
            &self.machine_name,
            &self.apple_email,
            &mut self.dev_session,
            &team,
            self.storage.as_ref(),
            &self.max_certs_behavior,
        )
        .await
        .context("Failed to retrieve certificate identity")?;

        if let Some(callback) = &progress_callback {
            callback(0.1).await;
        }

        let mut app = Application::new(app_path)?;
        let special = app.get_special_app();'''
    replace(sideloader, original, '''        let mut app = Application::new(app_path)?;
        let special = app.get_special_app();
        let cert_identity = if special == Some(SpecialApp::MiniStore) {
            CertificateIdentity::retrieve_existing(
                &self.machine_name, &self.apple_email, &mut self.dev_session, &team, self.storage.as_ref(),
            ).await.context("MiniStore requires the existing iLoader certificate and private key")?
        } else {
            CertificateIdentity::retrieve(
                &self.machine_name, &self.apple_email, &mut self.dev_session, &team, self.storage.as_ref(),
                &self.max_certs_behavior,
            ).await.context("Failed to retrieve certificate identity")?
        };

        if let Some(callback) = &progress_callback {
            callback(0.1).await;
        }''')

    manifest = backend / "Cargo.toml"
    with manifest.open("a", encoding="utf-8") as output:
        output.write('\n[patch.crates-io]\nisideload = { path = "vendor/isideload-0.5.2" }\n')
    replace(backend / "Cargo.lock",
            f'name = "isideload"\nversion = "0.5.2"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{ISIDELOAD_SHA256}"\n',
            'name = "isideload"\nversion = "0.5.2"\n')
    config = backend / "tauri.conf.json"
    values = json.loads(config.read_text(encoding="utf-8"))
    values["app"]["windows"][0]["title"] = "MiniStore Certificate Bridge (based on iLoader)"
    values["plugins"]["updater"]["endpoints"] = []
    values["bundle"]["createUpdaterArtifacts"] = False
    config.write_text(json.dumps(values, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve()
    if len(sys.argv) == 3:
        data = Path(sys.argv[2]).read_bytes()
    else:
        with urllib.request.urlopen("https://static.crates.io/crates/isideload/isideload-0.5.2.crate", timeout=30) as response:
            data = response.read()
    prepare(root, data)

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `tsra_ksp_admin`: Crypto Officer administration of the Microsoft Tessera
//! HSM Key Storage Provider. Run it elevated.
//!
//! First setup of a factory-fresh EX partition:
//!
//! ```text
//! tsra_ksp_admin root show            # compare with the trusted value
//! tsra_ksp_admin root pin <SHA-384>
//! tsra_ksp_admin tpm create-key
//! tsra_ksp_admin officer rotate-psk --out co.psk
//! tsra_ksp_admin partition init --officer-psk co.psk --policy policy.bin \
//!     --csr-out pta.csr --seed-out mach.seed
//! # the partition owner signs pta.csr
//! tsra_ksp_admin partition final --officer-psk co.psk --policy policy.bin \
//!     --chain root.der --chain pta.der
//! tsra_ksp_admin user rotate-psk --from-default
//! tsra_ksp_admin status
//! ```

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("tsra_ksp_admin runs on Windows only");
    std::process::ExitCode::FAILURE
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    cli::run()
}

#[cfg(windows)]
mod cli {
    use std::path::Path;
    use std::path::PathBuf;
    use std::process::ExitCode;

    use clap::Args;
    use clap::Parser;
    use clap::Subcommand;
    use tsra_ksp::admin;
    use tsra_ksp::admin::KspError;
    use tsra_ksp::admin::Officer;
    use tsra_ksp::admin::Protector;
    use tsra_ksp::admin::Role;

    #[derive(Parser)]
    #[command(
        name = "tsra_ksp_admin",
        version,
        about = "Crypto Officer administration of the Microsoft Tessera HSM Key Storage Provider"
    )]
    struct Cli {
        /// Partition path; default: the first EX partition.
        #[arg(long, global = true)]
        device: Option<String>,
        #[command(subcommand)]
        command: Command,
    }

    #[derive(Subcommand)]
    enum Command {
        /// Report registration, configuration, stored secrets and partitions.
        Status,
        /// The pinned device root.
        #[command(subcommand)]
        Root(RootCommand),
        /// The Crypto Officer PSK.
        #[command(subcommand)]
        Officer(OfficerCommand),
        /// Partition provisioning.
        #[command(subcommand)]
        Partition(PartitionCommand),
        /// The Crypto User PSK the provider presents.
        #[command(subcommand)]
        User(UserCommand),
        /// The TPM key that protects stored secrets.
        #[command(subcommand)]
        Tpm(TpmCommand),
    }

    #[derive(Subcommand)]
    enum RootCommand {
        /// Print the SHA-384 of the root public key the device advertises.
        Show,
        /// Pin a root after comparing it with an independently trusted value.
        Pin {
            /// SHA-384 of the root SubjectPublicKeyInfo, in hex.
            sha384: String,
        },
    }

    #[derive(Args)]
    struct Protect {
        /// Protect with DPAPI (machine scope) instead of the TPM.
        #[arg(long)]
        dpapi: bool,
    }

    impl Protect {
        fn protector(&self) -> Protector {
            if self.dpapi {
                Protector::Dpapi
            } else {
                Protector::Tpm
            }
        }
    }

    #[derive(Subcommand)]
    enum OfficerCommand {
        /// Replace the Crypto Officer PSK with a fresh random one.
        RotatePsk {
            /// Protected file for the new PSK.
            #[arg(long)]
            out: PathBuf,
            /// Protected file of the current PSK; omit on a fresh partition.
            #[arg(long)]
            current: Option<PathBuf>,
            #[command(flatten)]
            protect: Protect,
        },
    }

    #[derive(Subcommand)]
    enum PartitionCommand {
        /// Initialize the partition and write the PTA certificate request.
        Init {
            #[arg(long)]
            officer_psk: PathBuf,
            /// The partition owner's policy.
            #[arg(long)]
            policy: PathBuf,
            /// Where to write the PTA certificate request (DER).
            #[arg(long)]
            csr_out: PathBuf,
            /// Protected file for the new machine seed; must not exist.
            #[arg(long)]
            seed_out: PathBuf,
            #[command(flatten)]
            protect: Protect,
        },
        /// Finalize the partition with the owner-signed PTA chain.
        Final {
            #[arg(long)]
            officer_psk: PathBuf,
            #[arg(long)]
            policy: PathBuf,
            /// Certificates (DER), root first; repeat for each.
            #[arg(long = "chain", required = true)]
            chain: Vec<PathBuf>,
        },
    }

    #[derive(Subcommand)]
    enum UserCommand {
        /// Replace the Crypto User PSK with a fresh random one.
        RotatePsk {
            /// The partition still has its factory-default Crypto User PSK.
            #[arg(long)]
            from_default: bool,
            #[command(flatten)]
            protect: Protect,
        },
    }

    #[derive(Subcommand)]
    enum TpmCommand {
        /// Create the TPM key that protects stored secrets.
        CreateKey,
    }

    /// A failure, reported in words.
    struct Failure(String);

    impl From<KspError> for Failure {
        fn from(err: KspError) -> Self {
            Failure(err.to_string())
        }
    }

    type Outcome = Result<(), Failure>;

    pub fn run() -> ExitCode {
        let cli = Cli::parse();
        match dispatch(&cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(Failure(message)) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        }
    }

    fn read(path: &Path) -> Result<Vec<u8>, Failure> {
        std::fs::read(path).map_err(|err| Failure(format!("{}: {err}", path.display())))
    }

    fn parse_sha384(hex_digest: &str) -> Result<[u8; 48], Failure> {
        hex::decode(hex_digest.trim())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| Failure("expected 96 hex digits (SHA-384)".into()))
    }

    /// The officer's connection, under the pinned root.
    fn officer(cli: &Cli) -> Result<Officer, Failure> {
        let root = admin::pinned_root()?
            .ok_or_else(|| Failure("no root is pinned; run `root show` and `root pin`".into()))?;
        let (path, advertised) = admin::device_root(cli.device.as_deref())?;
        if advertised != root {
            return Err(Failure(format!(
                "{path} advertises root {}, not the pinned {}",
                hex::encode(advertised),
                hex::encode(root)
            )));
        }
        Ok(Officer::connect(Some(&path), root)?)
    }

    fn dispatch(cli: &Cli) -> Outcome {
        match &cli.command {
            Command::Status => status(),
            Command::Root(RootCommand::Show) => {
                let (path, root) = admin::device_root(cli.device.as_deref())?;
                println!("{path}");
                println!("root SHA-384: {}", hex::encode(root));
                println!("Compare it with an independently trusted value before pinning it.");
                Ok(())
            }
            Command::Root(RootCommand::Pin { sha384 }) => {
                admin::pin_root(&parse_sha384(sha384)?)?;
                println!("root pinned");
                Ok(())
            }
            Command::Officer(OfficerCommand::RotatePsk {
                out,
                current,
                protect,
            }) => {
                officer(cli)?.rotate_psk(
                    Role::Officer,
                    current.as_deref(),
                    out,
                    protect.protector(),
                )?;
                println!("Crypto Officer PSK rotated; stored in {}", out.display());
                Ok(())
            }
            Command::Partition(PartitionCommand::Init {
                officer_psk,
                policy,
                csr_out,
                seed_out,
                protect,
            }) => {
                let csr = officer(cli)?.init_partition(
                    officer_psk,
                    &read(policy)?,
                    seed_out,
                    protect.protector(),
                )?;
                std::fs::write(csr_out, csr)
                    .map_err(|err| Failure(format!("{}: {err}", csr_out.display())))?;
                println!(
                    "partition initialized; send {} to the partition owner",
                    csr_out.display()
                );
                Ok(())
            }
            Command::Partition(PartitionCommand::Final {
                officer_psk,
                policy,
                chain,
            }) => {
                let certs = chain
                    .iter()
                    .map(|p| read(p))
                    .collect::<Result<Vec<_>, _>>()?;
                officer(cli)?.finalize_partition(officer_psk, &read(policy)?, &certs)?;
                println!("partition finalized");
                Ok(())
            }
            Command::User(UserCommand::RotatePsk {
                from_default,
                protect,
            }) => {
                admin::ensure_state_dir()?;
                let file = admin::user_psk_file()?;
                let current = (!from_default).then_some(file.as_path());
                officer(cli)?.rotate_psk(Role::User, current, &file, protect.protector())?;
                admin::set_user_psk_file(&file)?;
                println!("Crypto User PSK rotated; stored in {}", file.display());
                println!("Restart processes that hold provider sessions.");
                Ok(())
            }
            Command::Tpm(TpmCommand::CreateKey) => {
                admin::create_tpm_key()?;
                println!("TPM protector key ready");
                Ok(())
            }
        }
    }

    fn yes(flag: bool) -> &'static str {
        if flag { "yes" } else { "no" }
    }

    fn status() -> Outcome {
        let s = admin::status()?;
        println!("registered with CNG:  {}", yes(s.registered));
        println!("state directory:      {}", s.state_dir.display());
        println!(
            "FIPS policy:          {} (Windows policy: {})",
            if s.fips { "on" } else { "off" },
            if s.windows_fips { "on" } else { "off" }
        );
        match s.pinned_root {
            Some(root) => println!("pinned root SHA-384:  {}", hex::encode(root)),
            None => println!("pinned root SHA-384:  not pinned"),
        }
        let protector = match s.user_psk.protector {
            Some(Protector::Tpm) => "TPM",
            Some(Protector::Dpapi) => "DPAPI (machine)",
            None => "missing or unreadable",
        };
        println!(
            "Crypto User PSK:      {} ({protector}){}",
            s.user_psk.path.display(),
            if s.user_psk.staged {
                "; an interrupted rotation is pending, rotate again"
            } else {
                ""
            }
        );
        println!("TPM protector key:    {}", yes(s.tpm_key));
        if s.partitions.is_empty() {
            println!("partitions:           none");
        }
        for (partition, root) in &s.partitions {
            let revs = partition
                .api_revs
                .as_ref()
                .map_or("unknown".to_owned(), |(min, max)| {
                    format!("API {min}-{max}")
                });
            println!("partition {}: {revs}", partition.path);
            if let Some(root) = root {
                let pinned = s.pinned_root.is_some_and(|pinned| pinned == *root);
                println!(
                    "  advertised root:    {} ({})",
                    hex::encode(root),
                    if pinned { "pinned" } else { "not pinned" }
                );
            }
        }
        Ok(())
    }
}

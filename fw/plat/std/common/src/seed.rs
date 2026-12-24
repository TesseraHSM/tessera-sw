// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Device UDS configuration shared by the host-native emulators.

use std::fs::File;
use std::io;
use std::io::Read;
use std::path::Path;

use tsra_fw_hsm_pal_traits::UDS_SEED_LEN;
use zeroize::Zeroizing;

/// Emulator settings as `;`-separated `key=value` pairs.
pub const EMU_ARGS_ENV: &str = "TSRA_EMU_ARGS";

/// An emulated device's UDS, retained across partition resets and zeroized on drop.
pub struct StdUds(Zeroizing<[u8; UDS_SEED_LEN]>);

impl StdUds {
    /// Load `uds_file` from [`EMU_ARGS_ENV`], or generate an ephemeral UDS.
    ///
    /// A configured file must contain exactly 48 raw bytes, not all zero.
    /// Invalid configuration or a failed read is an error, never a fallback.
    pub fn from_env() -> io::Result<Self> {
        match std::env::var(EMU_ARGS_ENV) {
            Ok(args) => match uds_file(&args)? {
                Some(path) => Self::from_file(Path::new(path)),
                None => Self::generate(),
            },
            Err(std::env::VarError::NotPresent) => Self::generate(),
            Err(std::env::VarError::NotUnicode(_)) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TSRA_EMU_ARGS must be valid Unicode",
            )),
        }
    }

    /// Generate a device-specific UDS using the host CSPRNG.
    pub fn generate() -> io::Result<Self> {
        let mut seed = Zeroizing::new([0; UDS_SEED_LEN]);
        tsra_crypto::Rng::rand_bytes(seed.as_mut())
            .map_err(|_| io::Error::other("failed to generate emulator UDS"))?;
        Self::validate(seed)
    }

    /// Load a persistent device UDS without modifying the file or its permissions.
    pub fn from_file(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let mut seed = Zeroizing::new([0; UDS_SEED_LEN]);
        file.read_exact(seed.as_mut())?;
        let mut extra = Zeroizing::new([0u8; 1]);
        if file.read(extra.as_mut())? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UDS file must contain exactly 48 bytes",
            ));
        }
        Self::validate(seed)
    }

    /// Borrow the seed for partition key derivation; never log these bytes.
    pub fn as_bytes(&self) -> &[u8; UDS_SEED_LEN] {
        &self.0
    }

    fn validate(seed: Zeroizing<[u8; UDS_SEED_LEN]>) -> io::Result<Self> {
        if seed.iter().all(|&b| b == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UDS must not be all zero",
            ));
        }
        Ok(Self(seed))
    }
}

fn uds_file(args: &str) -> io::Result<Option<&str>> {
    let mut path = None;
    for pair in args.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .map(|(key, value)| (key.trim(), value.trim()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TSRA_EMU_ARGS: expected key=value",
                )
            })?;
        if key != "uds_file" || value.is_empty() || path.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TSRA_EMU_ARGS: expected a single nonempty uds_file setting",
            ));
        }
        path = Some(value);
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    use super::*;

    struct SeedFile(PathBuf);

    impl SeedFile {
        fn new(bytes: &[u8]) -> Self {
            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "tsra-uds-{}-{}.bin",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed),
            ));
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .open(&path)
                .expect("create seed file");
            let seed_file = Self(path);
            file.write_all(bytes).expect("write seed file");
            seed_file
        }
    }

    impl Drop for SeedFile {
        fn drop(&mut self) {
            std::fs::remove_file(&self.0).expect("remove seed file");
        }
    }

    #[test]
    fn uds_configuration_matches_args_syntax() {
        assert_eq!(uds_file(" ; ").unwrap(), None);
        assert_eq!(
            uds_file(" ; uds_file = C:\\private\\device = a.uds ; ").unwrap(),
            Some("C:\\private\\device = a.uds")
        );
        for invalid in [
            "uds_file",
            "uds_file=",
            "uds_file= ",
            "uds_file=a;uds_file=b",
            "uds=secret",
            "uds_file=a;unknown=b",
        ] {
            assert!(uds_file(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn uds_file_is_reusable_and_invalid_files_are_rejected() {
        let file = SeedFile::new(&[0x5a; UDS_SEED_LEN]);
        let first = StdUds::from_file(&file.0).expect("load device seed");
        let second = StdUds::from_file(&file.0).expect("reload device seed");
        assert!(first.as_bytes() == second.as_bytes());
        assert!(first.as_bytes() == &[0x5a; UDS_SEED_LEN]);

        for bytes in [
            &[][..],
            &[0x5a; UDS_SEED_LEN - 1][..],
            &[0x5a; UDS_SEED_LEN + 1][..],
            &[0; UDS_SEED_LEN][..],
        ] {
            let invalid = SeedFile::new(bytes);
            assert!(StdUds::from_file(&invalid.0).is_err());
        }

        let missing = file.0.clone();
        drop(file);
        assert_eq!(
            StdUds::from_file(&missing)
                .err()
                .expect("missing seed")
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn ephemeral_devices_have_distinct_uds() {
        let first = StdUds::generate().expect("first device");
        let second = StdUds::generate().expect("second device");
        assert!(first.as_bytes() != second.as_bytes());
    }
}

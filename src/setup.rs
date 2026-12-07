//! Setup structures for Dory PCS
//!
//! The setup consists of:
//! - Prover setup: generators and parameters needed for proving
//! - Verifier setup: precomputed values for efficient verification

use crate::primitives::arithmetic::{Group, PairingCurve};
use crate::primitives::serialization::{DoryDeserialize, DorySerialize};

#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
use std::fs::{self, File, OpenOptions};
#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
use std::io::{self, BufReader, BufWriter, Write};
#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
use std::path::{Path, PathBuf};

/// Prover setup parameters
///
/// Contains the generators and parameters needed to create proofs.
/// The setup is transparent (no trusted setup) and can be generated
/// from public randomness.
///
/// For square matrices: |Γ₁| = |Γ₂| = 2^((max_log_n+1)/2)
#[derive(Clone, Debug, DorySerialize, DoryDeserialize)]
pub struct ProverSetup<E: PairingCurve> {
    /// Γ₁ - column generators in G1
    pub g1_vec: Vec<E::G1>,

    /// Γ₂ - row generators in G2
    pub g2_vec: Vec<E::G2>,

    /// h₁ - blinding generator in G1
    pub h1: E::G1,

    /// h₂ - blinding generator in G2
    pub h2: E::G2,

    /// h_t = e(h₁, h₂) - precomputed pairing
    pub ht: E::GT,
}

/// Verifier setup parameters
///
/// Contains precomputed pairing values for efficient verification.
/// Derived from the prover setup.
#[derive(Clone, Debug, DorySerialize, DoryDeserialize)]
pub struct VerifierSetup<E: PairingCurve> {
    /// Δ₁L\[k\] = e(Γ₁\[..2^(k-1)\], Γ₂\[..2^(k-1)\])
    pub delta_1l: Vec<E::GT>,

    /// Δ₁R\[k\] = e(Γ₁\[2^(k-1)..2^k\], Γ₂\[..2^(k-1)\])
    pub delta_1r: Vec<E::GT>,

    /// Δ₂L\[k\] = same as Δ₁L\[k\]
    pub delta_2l: Vec<E::GT>,

    /// Δ₂R\[k\] = e(Γ₁\[..2^(k-1)\], Γ₂\[2^(k-1)..2^k\])
    pub delta_2r: Vec<E::GT>,

    /// χ\[k\] = e(Γ₁\[..2^k\], Γ₂\[..2^k\])
    pub chi: Vec<E::GT>,

    /// First G1 generator
    pub g1_0: E::G1,

    /// First G2 generator
    pub g2_0: E::G2,

    /// Blinding generator in G1
    pub h1: E::G1,

    /// Blinding generator in G2
    pub h2: E::G2,

    /// h_t = e(h₁, h₂)
    pub ht: E::GT,

    /// Maximum log₂ of polynomial size supported
    pub max_log_n: usize,
}

impl<E: PairingCurve> ProverSetup<E> {
    /// Generate new prover setup with transparent randomness
    ///
    /// For square matrices, generates n = 2^((max_log_n+1)/2) generators for both G1 and G2,
    /// supporting polynomials up to 2^max_log_n coefficients arranged as n×n matrices.
    ///
    /// # Parameters
    /// - `max_log_n`: Maximum log₂ of polynomial size (for n×n matrix with n² = 2^max_log_n)
    ///
    /// # Returns
    /// A new `ProverSetup` with randomly generated parameters
    pub fn new(max_log_n: usize) -> Self {
        // For square matrices: n = 2^((max_log_n+1)/2)
        let n = 1 << max_log_n.div_ceil(2);
        // Generate n random G1 generators (Γ₁)
        let g1_vec: Vec<E::G1> = (0..n).map(|_| E::G1::random()).collect();
        // Generate n random G2 generators (Γ₂)
        let g2_vec: Vec<E::G2> = (0..n).map(|_| E::G2::random()).collect();

        // Generate blinding generators
        let h1 = E::G1::random();
        let h2 = E::G2::random();

        // Precompute e(h₁, h₂)
        let ht = E::pair(&h1, &h2);

        Self {
            g1_vec,
            g2_vec,
            h1,
            h2,
            ht,
        }
    }

    /// Derive verifier setup from prover setup
    ///
    /// Precomputes pairing values for efficient verification by computing
    /// delta and chi values for all rounds of the inner product protocol.
    pub fn to_verifier_setup(&self) -> VerifierSetup<E> {
        let max_num_rounds = self.g1_vec.len().trailing_zeros() as usize;

        let mut delta_1l = Vec::with_capacity(max_num_rounds + 1);
        let mut delta_1r = Vec::with_capacity(max_num_rounds + 1);
        let mut delta_2r = Vec::with_capacity(max_num_rounds + 1);
        let mut chi = Vec::with_capacity(max_num_rounds + 1);

        for k in 0..=max_num_rounds {
            if k == 0 {
                // Base case: identities for deltas, single pairing for chi
                delta_1l.push(E::GT::identity());
                delta_1r.push(E::GT::identity());
                delta_2r.push(E::GT::identity());
                chi.push(E::pair(&self.g1_vec[0], &self.g2_vec[0]));
            } else {
                let half_len = 1 << (k - 1);
                let full_len = 1 << k;

                let g1_first_half = &self.g1_vec[..half_len];
                let g1_second_half = &self.g1_vec[half_len..full_len];
                let g2_first_half = &self.g2_vec[..half_len];
                let g2_second_half = &self.g2_vec[half_len..full_len];

                // Δ₁L[k] = χ[k-1] (reuse previous chi)
                delta_1l.push(chi[k - 1]);

                // Δ₁R[k] = e(Γ₁[2^(k-1)..2^k], Γ₂[..2^(k-1)])
                delta_1r.push(E::multi_pair(g1_second_half, g2_first_half));

                // Δ₂R[k] = e(Γ₁[..2^(k-1)], Γ₂[2^(k-1)..2^k])
                delta_2r.push(E::multi_pair(g1_first_half, g2_second_half));

                // χ[k] = χ[k-1] + e(Γ₁[2^(k-1)..2^k], Γ₂[2^(k-1)..2^k]) (incremental)
                chi.push(chi[k - 1].add(&E::multi_pair(g1_second_half, g2_second_half)));
            }
        }

        VerifierSetup {
            delta_1l: delta_1l.clone(),
            delta_1r,
            delta_2l: delta_1l, // Δ₂L = Δ₁L
            delta_2r,
            chi,
            g1_0: self.g1_vec[0],
            g2_0: self.g2_vec[0],
            h1: self.h1,
            h2: self.h2,
            ht: self.ht,
            max_log_n: max_num_rounds * 2, // Since square matrices: max_log_n = 2 * max_nu
        }
    }

    /// Returns the maximum nu (log column dimension) supported by this setup
    #[inline]
    pub fn max_nu(&self) -> usize {
        self.g1_vec.len().trailing_zeros() as usize
    }

    /// Returns the maximum sigma (log row dimension) supported by this setup
    ///
    /// For square matrices, this always equals max_nu()
    #[inline]
    pub fn max_sigma(&self) -> usize {
        self.max_nu()
    }

    /// Returns the maximum log₂ of polynomial size supported
    ///
    /// For n×n matrices: max_log_n = 2 * max_nu
    #[inline]
    pub fn max_log_n(&self) -> usize {
        self.max_nu() * 2
    }
}

#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
fn urs_curve_tag(_curve_name: &str) -> Option<&'static str> {
    #[cfg(feature = "bls12-381")]
    {
        use crate::backends::arkworks::BLS12_381;

        // Compare within this build. TypeId would require a 'static bound on
        // the public setup API. The type name itself never goes on disk.
        (_curve_name == std::any::type_name::<BLS12_381>()).then_some(BLS12_381::URS_TAG)
    }
    #[cfg(not(feature = "bls12-381"))]
    {
        None
    }
}

#[cfg(all(
    feature = "prepared-cache",
    any(feature = "bn254", feature = "bls12-381"),
    feature = "disk-persistence",
    not(target_arch = "wasm32")
))]
fn invalidate_setup_cache(curve_name: &str) {
    if urs_curve_tag(curve_name).is_some() {
        #[cfg(feature = "bls12-381")]
        crate::backends::arkworks::bls12_381::invalidate_cache();
    } else {
        #[cfg(feature = "bn254")]
        crate::backends::arkworks::invalidate_cache();
    }
}

/// Get the full path to the setup file for a curve and size
///
/// BLS12-381 uses `dory_bls12_381_{max_log_n}.urs`. BN254 and all other curve
/// types share the legacy `dory_{max_log_n}.urs` path for the same size. Writing
/// an untagged setup to disk also invalidates the BN254 prepared-point cache
/// when it is enabled.
///
/// Determines the appropriate storage directory based on the OS:
/// - Linux: `~/.cache/dory/`
/// - macOS: `~/Library/Caches/dory/`
/// - Windows: `{FOLDERID_LocalAppData}\dory\`
///
/// Note: Detects OS at runtime by checking environment variables then chooses XDG cache directory for persistent storage.
#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
fn get_storage_path(max_log_n: usize, curve_name: &str) -> Option<PathBuf> {
    let cache_directory = {
        // Check for Windows first (LOCALAPPDATA is Windows-specific)
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            Some(PathBuf::from(local_app_data))
        } else if let Ok(home) = std::env::var("HOME") {
            let mut path = PathBuf::from(&home);

            // Check if Library/Caches exists (macOS indicator)
            let macos_cache = {
                let mut test_path = PathBuf::from(&home);
                test_path.push("Library");
                test_path.push("Caches");
                test_path.exists()
            };

            if macos_cache {
                path.push("Library");
                path.push("Caches");
            } else {
                // Linux and other Unix-like systems
                path.push(".cache");
            }
            Some(path)
        } else {
            None
        }
    };

    cache_directory.map(|mut path| {
        path.push("dory");
        let filename = match urs_curve_tag(curve_name) {
            Some(tag) => format!("dory_{tag}_{max_log_n}.urs"),
            None => format!("dory_{max_log_n}.urs"),
        };
        path.push(filename);
        path
    })
}

/// A temporary setup file, removed when dropped unless it was renamed into
/// place.
///
/// Dropping it also runs while a panic unwinds, so a failed write does not
/// leave a stray file behind. A process that is killed mid-write still
/// leaves its `dory_*.urs.*.tmp` file.
#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
struct TempSetupFile {
    path: PathBuf,
    renamed: bool,
}

#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
impl TempSetupFile {
    /// Creates a new, empty temporary file next to `path`.
    ///
    /// The name carries 128 random bits and the file is opened with
    /// exclusive creation, so two writers never share a temporary file, even
    /// across processes, containers, or hosts that share the directory.
    fn create_next_to(path: &Path) -> io::Result<(Self, File)> {
        use rand_core::RngCore;

        loop {
            let mut suffix = [0u8; 16];
            rand_core::OsRng.fill_bytes(&mut suffix);
            let mut temp_path = path.as_os_str().to_owned();
            temp_path.push(".");
            for byte in suffix {
                temp_path.push(format!("{byte:02x}"));
            }
            temp_path.push(".tmp");
            let temp_path = PathBuf::from(temp_path);

            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
            {
                Ok(file) => {
                    let temp = Self {
                        path: temp_path,
                        renamed: false,
                    };
                    return Ok((temp, file));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Renames the temporary file to `path`, replacing any file there.
    fn rename_to(&mut self, path: &Path) -> io::Result<()> {
        fs::rename(&self.path, path)?;
        self.renamed = true;
        Ok(())
    }
}

#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
impl Drop for TempSetupFile {
    fn drop(&mut self) {
        if !self.renamed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Makes a rename or link into `path`'s directory survive a power loss.
///
/// Failure is only logged: the file is already published for this boot.
#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32"), unix))]
fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        if let Err(e) = File::open(parent).and_then(|dir| dir.sync_all()) {
            tracing::warn!("Failed to sync {}: {e}", parent.display());
        }
    }
}

/// Windows cannot open a directory as a `File` to sync it, so this does
/// nothing there.
#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32"), not(unix)))]
fn sync_parent_dir(_path: &Path) {}

/// Writes both setups to a new temporary file next to `path`.
///
/// The callers then move or link the complete file to `path` in one step,
/// so a concurrent reader never sees a partly written setup file. The
/// temporary file is removed when the returned guard is dropped, unless it
/// was renamed into place.
#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
fn write_temp_setup<E: PairingCurve>(
    prover: &ProverSetup<E>,
    verifier: &VerifierSetup<E>,
    path: &Path,
) -> TempSetupFile
where
    ProverSetup<E>: DorySerialize,
    VerifierSetup<E>: DorySerialize,
{
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .unwrap_or_else(|e| panic!("Failed to create storage directory: {e}"));
    }

    let (temp, file) = TempSetupFile::create_next_to(path)
        .unwrap_or_else(|e| panic!("Failed to create setup file: {e}"));
    let mut writer = BufWriter::new(file);

    DorySerialize::serialize_compressed(prover, &mut writer)
        .unwrap_or_else(|e| panic!("Failed to serialize prover setup: {e}"));

    DorySerialize::serialize_compressed(verifier, &mut writer)
        .unwrap_or_else(|e| panic!("Failed to serialize verifier setup: {e}"));

    writer
        .flush()
        .unwrap_or_else(|e| panic!("Failed to write setup file: {e}"));
    writer
        .get_ref()
        .sync_all()
        .unwrap_or_else(|e| panic!("Failed to write setup file: {e}"));
    // The file is closed here, before the caller links or renames it.
    drop(writer);

    temp
}

/// Save prover and verifier setups to disk
///
/// Serializes both setups to a `.urs` file in the storage directory,
/// replacing any existing file. If the storage directory doesn't exist, it
/// will be created. The file is written under a temporary name and then
/// renamed, so a concurrent [`load_setup`] reads either the old file or the
/// new one, never a partial file.
///
/// # Panics
/// Panics if:
/// - Storage directory cannot be determined
/// - Directory creation fails
/// - File creation fails
/// - Serialization of prover or verifier setup fails
#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
pub fn save_setup<E: PairingCurve>(
    prover: &ProverSetup<E>,
    verifier: &VerifierSetup<E>,
    max_log_n: usize,
) where
    ProverSetup<E>: DorySerialize,
    VerifierSetup<E>: DorySerialize,
{
    let storage_path = get_storage_path(max_log_n, std::any::type_name::<E>())
        .expect("Failed to determine storage directory");

    tracing::info!("Saving setup to {}", storage_path.display());

    let mut temp = write_temp_setup(prover, verifier, &storage_path);
    temp.rename_to(&storage_path)
        .unwrap_or_else(|e| panic!("Failed to replace setup file: {e}"));
    sync_parent_dir(&storage_path);

    #[cfg(all(
        feature = "prepared-cache",
        any(feature = "bn254", feature = "bls12-381")
    ))]
    invalidate_setup_cache(std::any::type_name::<E>());

    tracing::info!("Successfully saved setup to disk");
}

/// Saves both setups to disk unless a setup file for `max_log_n` exists.
///
/// Returns whether this call created the file. Processes that generate a
/// setup at the same time thus all keep the first one saved: the others
/// load it, so no process switches setups midway through a run.
///
/// # Panics
/// Panics if the storage directory cannot be determined, or if writing or
/// publishing the file fails.
#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
pub(crate) fn save_setup_if_absent<E: PairingCurve>(
    prover: &ProverSetup<E>,
    verifier: &VerifierSetup<E>,
    max_log_n: usize,
) -> bool
where
    ProverSetup<E>: DorySerialize,
    VerifierSetup<E>: DorySerialize,
{
    let storage_path = get_storage_path(max_log_n, std::any::type_name::<E>())
        .expect("Failed to determine storage directory");
    let mut temp = write_temp_setup(prover, verifier, &storage_path);

    // A hard link publishes the complete file, and fails if the file exists.
    let created = match fs::hard_link(&temp.path, &storage_path) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        // The file system has no hard links. Renaming is still atomic, but
        // another process can save between the check and the rename.
        Err(_) if storage_path.exists() => false,
        Err(_) => {
            temp.rename_to(&storage_path)
                .unwrap_or_else(|e| panic!("Failed to create setup file: {e}"));
            true
        }
    };
    // After a link or a lost race, the temporary file is no longer needed.
    drop(temp);

    if created {
        sync_parent_dir(&storage_path);
        tracing::info!("Saved setup to {}", storage_path.display());
        #[cfg(all(
            feature = "prepared-cache",
            any(feature = "bn254", feature = "bls12-381")
        ))]
        invalidate_setup_cache(std::any::type_name::<E>());
    }

    created
}

/// Load prover and verifier setups from disk
///
/// Attempts to deserialize both setups from the saved `.urs` file.
///
/// # Errors
/// Returns `DoryError::InvalidURS` if:
/// - Storage directory cannot be determined
/// - Setup file doesn't exist
/// - File cannot be opened
/// - Deserialization fails
#[cfg(all(feature = "disk-persistence", not(target_arch = "wasm32")))]
pub fn load_setup<E: PairingCurve>(
    max_log_n: usize,
) -> Result<(ProverSetup<E>, VerifierSetup<E>), crate::DoryError>
where
    ProverSetup<E>: DoryDeserialize,
    VerifierSetup<E>: DoryDeserialize,
{
    let storage_path =
        get_storage_path(max_log_n, std::any::type_name::<E>()).ok_or_else(|| {
            crate::DoryError::InvalidURS("Failed to determine storage directory".to_string())
        })?;

    if !storage_path.exists() {
        return Err(crate::DoryError::InvalidURS(format!(
            "Setup file not found at {}",
            storage_path.display()
        )));
    }

    tracing::info!("Looking for saved setup at {}", storage_path.display());

    let file = File::open(&storage_path).map_err(|e| {
        // The file can be removed between the check above and this open.
        if e.kind() == io::ErrorKind::NotFound {
            crate::DoryError::InvalidURS(format!(
                "Setup file not found at {}",
                storage_path.display()
            ))
        } else {
            crate::DoryError::InvalidURS(format!("Failed to open setup file: {e}"))
        }
    })?;

    let mut reader = BufReader::new(file);

    let prover = DoryDeserialize::deserialize_compressed(&mut reader).map_err(|e| {
        crate::DoryError::InvalidURS(format!("Failed to deserialize prover setup: {e}"))
    })?;

    let verifier = DoryDeserialize::deserialize_compressed(&mut reader).map_err(|e| {
        crate::DoryError::InvalidURS(format!("Failed to deserialize verifier setup: {e}"))
    })?;

    tracing::info!("Loaded setup for max_log_n={}", max_log_n);

    Ok((prover, verifier))
}

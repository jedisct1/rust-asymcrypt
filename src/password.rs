use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::crypto::SHARED_SECRET_LEN;
use crate::format::{Argon2Meta, MAX_ARGON2_ITERATIONS, MAX_ARGON2_MEM_KIB};

pub const DEFAULT_MEM_KIB: u32 = 256 * 1024;
pub const DEFAULT_ITERATIONS: u32 = 3;
pub const DEFAULT_PARALLELISM: u32 = 1;

pub fn resolve_argon2_params(
    mem_kib: Option<u32>,
    iterations: Option<u32>,
    parallelism: Option<u32>,
) -> Result<(u32, u32, u32)> {
    let mem_kib = mem_kib.unwrap_or(DEFAULT_MEM_KIB);
    let iterations = iterations.unwrap_or(DEFAULT_ITERATIONS);
    let parallelism = parallelism.unwrap_or(DEFAULT_PARALLELISM);
    let max_lanes = MAX_ARGON2_MEM_KIB / Params::MIN_M_COST;
    if !(1..=max_lanes).contains(&parallelism) {
        bail!("--argon2-lanes must be between 1 and {max_lanes}");
    }
    let min_mem_kib = Params::MIN_M_COST * parallelism;
    if !(min_mem_kib..=MAX_ARGON2_MEM_KIB).contains(&mem_kib) {
        bail!("--argon2-mem must be between {min_mem_kib} and {MAX_ARGON2_MEM_KIB} KiB");
    }
    if !(1..=MAX_ARGON2_ITERATIONS).contains(&iterations) {
        bail!("--argon2-iters must be between 1 and {MAX_ARGON2_ITERATIONS}");
    }
    Ok((mem_kib, iterations, parallelism))
}

pub fn derive_key_from_password(
    password: &[u8],
    meta: &Argon2Meta,
) -> Result<[u8; SHARED_SECRET_LEN]> {
    let params = Params::new(
        meta.mem_kib,
        meta.iterations,
        meta.parallelism,
        Some(SHARED_SECRET_LEN),
    )
    .map_err(|e| anyhow::anyhow!("invalid Argon2 params: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; SHARED_SECRET_LEN];
    argon
        .hash_password_into(password, &meta.salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2id failed: {e}"))?;
    Ok(out)
}

pub fn read_password(prompt: &str, confirm: bool) -> Result<Vec<u8>> {
    match std::env::var("ASYMCRYPT_PASSWORD") {
        Ok(p) if p.is_empty() => bail!("ASYMCRYPT_PASSWORD is empty"),
        Ok(p) => return Ok(p.into_bytes()),
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => bail!("ASYMCRYPT_PASSWORD is not valid UTF-8"),
    }
    let pw = rpassword::prompt_password(prompt).context("reading password")?;
    if pw.is_empty() {
        bail!("empty password");
    }
    if confirm {
        let again = rpassword::prompt_password("Confirm password: ")
            .context("reading password confirmation")?;
        if again != pw {
            bail!("passwords do not match");
        }
    }
    Ok(pw.into_bytes())
}

pub fn random_salt() -> Result<[u8; 16]> {
    let mut s = [0u8; 16];
    getrandom::fill(&mut s).context("getrandom failed")?;
    Ok(s)
}

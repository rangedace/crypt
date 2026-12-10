use crate::format::{CHUNK, HEADER_SIZE, Header, TAG};
use aead_stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::Aes256Gcm;
use anyhow::{Context, Result, bail, ensure};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::Builder;
use zeroize::Zeroizing;

pub fn destination(source: &Path, decrypt: bool) -> Result<PathBuf> {
    if decrypt {
        ensure!(
            source.extension().is_some_and(|ext| ext == "enc"),
            "Specify --output to decrypt a file without an .enc suffix."
        );
        Ok(source.with_extension(""))
    } else {
        let mut path = source.as_os_str().to_owned();
        path.push(".enc");
        Ok(path.into())
    }
}

pub fn open_source(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1); // FILE_SHARE_READ
    }
    let file = options
        .open(path)
        .with_context(|| format!("Cannot open {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "Source must be a regular file.");
    Ok(file)
}

pub fn check_output(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => bail!("Output already exists: {}", path.display()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).context("Cannot inspect output path"),
    }
}

fn checkpoint(cancelled: &AtomicBool) -> Result<()> {
    ensure!(!cancelled.load(Ordering::Relaxed), "Operation interrupted.");
    Ok(())
}

enum Stream {
    Encrypt(EncryptorBE32<Aes256Gcm>),
    Decrypt(DecryptorBE32<Aes256Gcm>),
}

pub fn process(
    mut source: File,
    output: &Path,
    decrypt: bool,
    password: Zeroizing<Vec<u8>>,
    cancelled: &AtomicBool,
    mut advance: impl FnMut(u64),
) -> Result<u64> {
    let size = source.metadata()?.len();
    let header = if decrypt {
        let mut bytes = [0; HEADER_SIZE];
        source
            .read_exact(&mut bytes)
            .context("Incomplete Crypt header")?;
        Header::parse(bytes, size)?
    } else {
        Header::fresh(size)?
    };
    checkpoint(cancelled)?;
    let cipher = header.cipher(&password)?;
    drop(password);
    checkpoint(cancelled)?;
    let prefix = header.prefix().into();
    let mut stream = if decrypt {
        Stream::Decrypt(DecryptorBE32::from_aead(cipher, prefix))
    } else {
        Stream::Encrypt(EncryptorBE32::from_aead(cipher, prefix))
    };
    let dir = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    #[cfg(unix)]
    let parent = File::open(dir).context("Cannot open output directory for sync")?;
    let mut builder = Builder::new();
    builder.prefix(".crypt-");
    #[cfg(windows)]
    let temp = if decrypt {
        builder.make_in(dir.canonicalize()?, crate::windows_output::create_private)
    } else {
        builder.tempfile_in(dir)
    };
    #[cfg(not(windows))]
    let temp = builder.tempfile_in(dir);
    let mut temp = temp.context("Cannot create temporary output")?;
    if !decrypt {
        temp.write_all(&header.bytes)?;
    } else {
        advance(HEADER_SIZE as u64);
    }
    let mut remaining = header.length;
    let mut buf = Zeroizing::new(Vec::with_capacity(CHUNK + TAG));
    loop {
        checkpoint(cancelled)?;
        let plain = remaining.min(CHUNK as u64) as usize;
        let input = plain + if decrypt { TAG } else { 0 };
        buf.resize(input, 0);
        source
            .read_exact(&mut buf)
            .context("Incomplete input record")?;
        remaining -= plain as u64;
        if remaining == 0 {
            match stream {
                Stream::Encrypt(s) => s.encrypt_last_in_place(&header.bytes, &mut *buf),
                Stream::Decrypt(s) => s.decrypt_last_in_place(&header.bytes, &mut *buf),
            }
            .context("Final record authentication or encryption failed")?;
            temp.write_all(&buf)?;
            advance(input as u64);
            break;
        }
        match &mut stream {
            Stream::Encrypt(s) => s.encrypt_next_in_place(&header.bytes, &mut *buf),
            Stream::Decrypt(s) => s.decrypt_next_in_place(&header.bytes, &mut *buf),
        }
        .context("Record authentication or encryption failed")?;
        temp.write_all(&buf)?;
        advance(input as u64);
    }
    ensure!(source.read(&mut [0])? == 0, "Unexpected trailing input.");
    checkpoint(cancelled)?;
    temp.as_file().sync_all().context("Cannot flush output")?;
    checkpoint(cancelled)?;
    temp.persist_noclobber(output)
        .map_err(|e| e.error)
        .with_context(|| format!("Cannot publish {} without overwriting", output.display()))?;
    #[cfg(unix)]
    parent.sync_all().with_context(|| {
        format!(
            "Published {}, but could not sync the output directory",
            output.display()
        )
    })?;
    Ok(header.length)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interrupted_decryption_discards_partial_output() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let plain = dir.path().join("plain");
        let enc = dir.path().join("encrypted");
        let out = dir.path().join("restored");
        File::create(&plain)?.set_len(CHUNK as u64 + 1)?;
        let stop = AtomicBool::new(false);
        let password = || Zeroizing::new(b"test".to_vec());
        process(open_source(&plain)?, &enc, false, password(), &stop, |_| {})?;
        let err = process(open_source(&enc)?, &out, true, password(), &stop, |n| {
            if n > HEADER_SIZE as u64 {
                stop.store(true, Ordering::Relaxed);
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("interrupted"));
        assert!(plain.exists() && enc.exists() && !out.exists());
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        Ok(())
    }

    #[test]
    fn concurrent_destination_creation_preserves_the_winner() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let plain = dir.path().join("source");
        let output = dir.path().join("target");
        fs::write(&plain, b"input")?;
        let result = process(
            open_source(&plain)?,
            &output,
            false,
            Zeroizing::new(b"test".to_vec()),
            &AtomicBool::new(false),
            |_| fs::write(&output, b"winner").unwrap(),
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&output)?, b"winner");
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        Ok(())
    }
}

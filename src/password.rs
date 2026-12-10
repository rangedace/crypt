use anyhow::{Context, Result, ensure};
use std::fs::File;
use std::io::{self, IsTerminal, Read};
use zeroize::Zeroizing;

const MAX: usize = 4096;
const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";
pub type Secret = Zeroizing<Vec<u8>>;

fn validate(secret: Secret) -> Result<Secret> {
    ensure!(!secret.is_empty(), "Empty passwords are not allowed.");
    ensure!(secret.len() <= MAX, "Password exceeds 4096 bytes.");
    Ok(secret)
}

fn interactive(
    decrypt: bool,
    mut prompt: impl FnMut(&str) -> io::Result<String>,
) -> Result<Secret> {
    let password = validate(Zeroizing::new(prompt("Password: ")?.into_bytes()))?;
    if !decrypt {
        let confirm = Zeroizing::new(prompt("Confirm password: ")?.into_bytes());
        ensure!(password == confirm, "Passwords do not match.");
    }
    Ok(password)
}

fn from_line(mut reader: impl Read) -> Result<Secret> {
    // Allow a BOM, a CRLF and one extra byte to detect overlong input.
    let limit = UTF8_BOM.len() + MAX + 2 + 1;
    let mut bytes = Zeroizing::new(vec![0; limit]);
    let mut used = 0;
    while used < limit {
        let count = match reader.read(&mut bytes[used..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if let Some(i) = bytes[used..used + count].iter().position(|&b| b == b'\n') {
            used += i + 1;
            break;
        }
        used += count;
    }
    bytes.truncate(used);
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.starts_with(UTF8_BOM) {
        bytes.drain(..UTF8_BOM.len());
    }
    validate(bytes)
}

fn from_stdin() -> Result<Secret> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        // Keep the standard library's console encoding on Windows.
        return from_line(stdin.lock());
    }
    // Read redirected input directly into our zeroizing buffer. The process-wide
    // Stdin buffer would retain another copy beyond key derivation.
    #[cfg(windows)]
    use std::os::windows::io::AsHandle;
    #[cfg(windows)]
    let input = stdin.as_handle().try_clone_to_owned()?;
    #[cfg(unix)]
    use std::os::fd::AsFd;
    #[cfg(unix)]
    let input = stdin.as_fd().try_clone_to_owned()?;
    from_line(File::from(input))
}

pub fn obtain(arg: Option<Secret>, stdin: bool, decrypt: bool) -> Result<Secret> {
    if let Some(value) = arg {
        validate(value)
    } else if stdin {
        from_stdin().context("Cannot read password from stdin")
    } else {
        interactive(decrypt, |prompt| rpassword::prompt_password(prompt))
            .context("Interactive password entry failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_strips_one_bom_and_enforces_the_payload_limit() {
        for ending in [&b""[..], b"\n", b"\r\n"] {
            let input = |len| [UTF8_BOM, &vec![b'x'; len], ending].concat();
            assert!(from_line(input(0).as_slice()).is_err());
            assert_eq!(from_line(input(MAX).as_slice()).unwrap().len(), MAX);
            assert!(from_line(input(MAX + 1).as_slice()).is_err());
        }
        let literal = [UTF8_BOM, UTF8_BOM, b" abc \r\n"].concat();
        assert_eq!(
            &**from_line(&literal[..]).unwrap(),
            &[UTF8_BOM, b" abc "].concat()
        );
    }
    #[test]
    fn rejects_confirmation_mismatch() {
        let mut replies = ["first", "second"].into_iter();
        let err = interactive(false, |_| Ok(replies.next().unwrap().into())).unwrap_err();
        assert_eq!(err.to_string(), "Passwords do not match.");
    }
    #[test]
    fn stdin_preserves_spaces_and_limits_input() {
        assert_eq!(&**from_line(&b" a b \r\nnext"[..]).unwrap(), b" a b ");
        assert!(from_line(&b"\n"[..]).is_err());
        assert!(from_line(vec![1; MAX + 1].as_slice()).is_err());
        assert_eq!(from_line(vec![1; MAX].as_slice()).unwrap().len(), MAX);
    }
}

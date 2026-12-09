use anyhow::{Context, Result, ensure};
use std::io::{self, BufRead};
use zeroize::Zeroizing;

const MAX: usize = 4096;
type Secret = Zeroizing<Vec<u8>>;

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

fn from_line(reader: impl BufRead) -> Result<Secret> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX + 3));
    reader
        .take((MAX + 3) as u64)
        .read_until(b'\n', &mut bytes)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    validate(bytes)
}

pub fn obtain(arg: Option<String>, stdin: bool, decrypt: bool) -> Result<Secret> {
    if let Some(value) = arg {
        validate(Zeroizing::new(value.into_bytes()))
    } else if stdin {
        from_line(io::stdin().lock()).context("Cannot read password from stdin")
    } else {
        interactive(decrypt, |prompt| rpassword::prompt_password(prompt))
            .context("Interactive password entry failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

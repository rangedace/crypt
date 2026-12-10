use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};
use tempfile::tempdir;

const MIB: usize = 1 << 20;
const HEADER: usize = 55;

fn run(dir: &Path, args: &[&str], password: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_crypt"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !password.is_empty() {
        child.stdin.take().unwrap().write_all(password).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn success(out: Output) {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn failure(out: Output, expected: &str) {
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains(expected), "{error}");
}

#[test]
fn round_trips_empty_exact_chunk_and_large_unicode_file() {
    for size in [0, MIB - 1, MIB, MIB + 1, 2 * MIB, 16 * MIB + 37] {
        let d = tempdir().unwrap();
        let dir = d.path();
        let name = "été 空 🎵.bin";
        let enc = "été 空 🎵.bin.enc";
        let data: Vec<u8> = (0..size).map(|i| (i ^ (i >> 17)) as u8).collect();
        fs::write(dir.join(name), &data).unwrap();
        let out = run(
            dir,
            &["-q", "--password-stdin", "-f", name],
            b"\xef\xbb\xbf example password \r\n",
        );
        assert!(
            out.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        success(out);
        failure(
            run(dir, &["--password-stdin", "-d", "-f", enc], b""),
            "already exists",
        );
        let decrypt_dir = dir.join("restore");
        fs::create_dir(&decrypt_dir).unwrap();
        fs::copy(dir.join(enc), decrypt_dir.join(enc)).unwrap();
        success(run(
            &decrypt_dir,
            &["--password-stdin", "-d", "-f", enc],
            b" example password \n",
        ));
        assert_eq!(fs::read(decrypt_dir.join(name)).unwrap(), data);
        assert_eq!(fs::read(dir.join(name)).unwrap(), data);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(decrypt_dir.join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o077,
                0
            );
        }
    }
}

#[test]
fn decrypts_independent_v1_reference() {
    // Argon2id and AES-GCM computed independently with Node.js / OpenSSL.
    let vector = concat!(
        "4352595054454e4301010100000001000300000001000000",
        "000102030405060708090a0b0c0d0e0f10111213141516",
        "0500000000000000a17c524994f76451d845ab8e1b518cf7674f04f741"
    );
    let bytes: Vec<_> = (0..vector.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&vector[i..i + 2], 16).unwrap())
        .collect();
    let d = tempdir().unwrap();
    fs::write(d.path().join("vector.enc"), bytes).unwrap();
    success(run(
        d.path(),
        &["-qdf", "vector.enc", "--password-stdin"],
        b"format-v1-test\n",
    ));
    assert_eq!(fs::read(d.path().join("vector")).unwrap(), b"Crypt");
    #[cfg(windows)]
    {
        let output = Command::new("powershell.exe")
            .current_dir(d.path())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ErrorActionPreference = 'Stop'; \
                 $path = [IO.Path]::Combine([Environment]::CurrentDirectory, 'vector'); \
                 [IO.File]::GetAccessControl($path, 'Access').GetSecurityDescriptorSddlForm('Access')",
            ])
            .output()
            .unwrap();
        let acl = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        success(output);
        assert_eq!(acl, "D:P(A;;FA;;;OW)(A;;FA;;;SY)");
    }
}

#[cfg(unix)]
#[test]
fn interrupt_after_handler_installation_cancels_the_cli() {
    use rustix::process::{Pid, Signal, kill_process};
    use std::io::{BufRead, BufReader};
    let d = tempdir().unwrap();
    fs::File::create(d.path().join("input"))
        .unwrap()
        .set_len(64 * MIB as u64)
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_crypt"))
        .current_dir(d.path())
        .args(["-f", "input", "--password-stdin"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"signal test password\n")
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap())
        .lines()
        .map(Result::unwrap);
    assert!(lines.any(|s| s == "Encrypting..."));
    kill_process(Pid::from_child(&child), Signal::INT).unwrap();
    assert!(lines.any(|s| s.contains("interrupted")));
    assert!(!child.wait().unwrap().success());
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
}

#[test]
fn tampering_and_wrong_password_never_publish_plaintext() {
    let d = tempdir().unwrap();
    let dir = d.path();
    // Two full records and one final partial record, including equal plaintext blocks.
    fs::write(dir.join("data"), vec![23; 2 * MIB + 1]).unwrap();
    success(run(
        dir,
        &["-f", "data", "--password-stdin"],
        b"test input\n",
    ));
    let original = fs::read(dir.join("data.enc")).unwrap();
    let args = ["-df", "bad.enc", "-o", "out", "--password-stdin"];
    let reject = |bytes: &[u8], password: &[u8], error| {
        fs::write(dir.join("bad.enc"), bytes).unwrap();
        failure(run(dir, &args, password), error);
        assert!(!dir.join("out").exists());
        assert_eq!(fs::read_dir(dir).unwrap().count(), 3);
    };
    let pw = b"test input\n";
    reject(&original, b"wrong\n", "authentication");
    for (offset, reason) in [
        (0, "signature"),
        (8, "version"),
        (9, "cipher"),
        (10, "KDF"),
        (11, "flags"),
        (15, "Argon2id"),
        (19, "Argon2id"),
        (23, "Argon2id"),
        (24, "authentication"),
        (40, "authentication"),
        (47, "length"),
        (HEADER, "authentication"),
        (original.len() - 1, "authentication"),
    ] {
        let mut bad = original.clone();
        bad[offset] ^= 128;
        reject(&bad, pw, reason);
    }
    reject(&original[..HEADER - 1], pw, "header");
    reject(&original[..original.len() - 1], pw, "length");
    let mut extra = original.clone();
    extra.push(0);
    reject(&extra, pw, "length");
    let record = MIB + 16;
    let mut swapped = original.clone();
    swapped[HEADER..HEADER + 2 * record].rotate_left(record);
    reject(&swapped, pw, "authentication");
    swapped.drain(HEADER..HEADER + record);
    reject(&swapped, pw, "length");
}

#[test]
fn destinations_and_missing_inputs_are_protected() {
    let d = tempdir().unwrap();
    let dir = d.path();
    failure(
        run(dir, &["-f", "missing", "--password-stdin"], b""),
        "Cannot open",
    );
    assert!(
        !run(dir, &["-f", ".", "--password-stdin"], b"")
            .status
            .success()
    );
    fs::write(dir.join("a"), b"keep").unwrap();
    failure(
        run(dir, &["-f", "a", "-o", "a", "--password-stdin"], b""),
        "already exists",
    );
    fs::write(dir.join("a.enc"), b"keep output").unwrap();
    failure(
        run(dir, &["-f", "a", "--password-stdin"], b""),
        "already exists",
    );
    assert_eq!(fs::read(dir.join("a")).unwrap(), b"keep");
    assert_eq!(fs::read(dir.join("a.enc")).unwrap(), b"keep output");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("missing-target", dir.join("link")).unwrap();
        failure(
            run(dir, &["-f", "a", "-o", "link", "--password-stdin"], b""),
            "already exists",
        );
        assert!(!dir.join("missing-target").exists());
    }
}

#[test]
fn password_argument_warns_and_encryption_is_randomized() {
    let d = tempdir().unwrap();
    let dir = d.path();
    fs::write(dir.join("f"), b"payload").unwrap();
    for file in ["one", "two"] {
        let out = run(dir, &["-q", "-f", "f", "-p", "demo-only", "-o", file], b"");
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(msg.contains("process arguments") && msg.contains("shell history"));
        assert!(msg.contains("short password"));
        assert!(!msg.contains("demo-only"));
        success(out);
    }
    let a = fs::read(dir.join("one")).unwrap();
    let b = fs::read(dir.join("two")).unwrap();
    assert_ne!(&a[24..40], &b[24..40]);
    assert_ne!(&a[40..47], &b[40..47]);
    let restored = run(dir, &["-df", "two", "-o", "result", "-p", "demo-only"], b"");
    assert!(!String::from_utf8_lossy(&restored.stderr).contains("short password"));
    success(restored);
    assert_eq!(fs::read(dir.join("result")).unwrap(), b"payload");
    failure(
        run(
            dir,
            &["-f", "f", "-p", "example-only", "--password-stdin"],
            b"",
        ),
        "cannot be used",
    );
}

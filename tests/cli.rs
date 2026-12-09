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
    for size in [0, MIB, 16 * MIB + 37] {
        let d = tempdir().unwrap();
        let dir = d.path();
        let name = "été 空 🎵.bin";
        let enc = "été 空 🎵.bin.enc";
        let data: Vec<u8> = (0..size).map(|i| (i ^ (i >> 17)) as u8).collect();
        fs::write(dir.join(name), &data).unwrap();
        let out = run(
            dir,
            &["-q", "--password-stdin", "-f", name],
            b" example \r\n",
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
            b" example \n",
        ));
        assert_eq!(fs::read(decrypt_dir.join(name)).unwrap(), data);
        assert_eq!(fs::read(dir.join(name)).unwrap(), data);
    }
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
}

#[test]
fn password_argument_warns_and_encryption_is_randomized() {
    let d = tempdir().unwrap();
    let dir = d.path();
    fs::write(dir.join("f"), b"payload").unwrap();
    for file in ["one", "two"] {
        let out = run(
            dir,
            &["-q", "-f", "f", "-p", "example-only", "-o", file],
            b"",
        );
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(msg.contains("process arguments") && msg.contains("shell history"));
        assert!(!msg.contains("example-only"));
        success(out);
    }
    let a = fs::read(dir.join("one")).unwrap();
    let b = fs::read(dir.join("two")).unwrap();
    assert_ne!(&a[24..40], &b[24..40]);
    assert_ne!(&a[40..47], &b[40..47]);
    success(run(
        dir,
        &["-df", "two", "-o", "result", "-p", "example-only"],
        b"",
    ));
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

//! Interoperability with the system's OpenSSH client. Each test starts a
//! tinyssh server in-process and runs `ssh` against it; the tests are skipped
//! (with a note) when `ssh`/`ssh-keygen` are not installed.

mod common;

use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tinyssh::{AuthorizedKeys, Config, HostKey};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::process::Command;

/// The post-quantum key exchange method, which OpenSSH has since 9.9.
const HYBRID: &str = "mlkem768x25519-sha256";
/// The method for clients that prefer P-384 or lack the hybrid.
const ECDH: &str = "ecdh-sha2-nistp384";

struct Fixture {
    dir: PathBuf,
    port: u16,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts a server that accepts `id` (and not `other`, nor the P-256 and
/// Ed25519 keys `p256` and `ed25519`).
async fn start(adjust: impl FnOnce(&mut Config)) -> Option<Fixture> {
    if !common::have_openssh() {
        eprintln!("skipping: OpenSSH client tools not installed");
        return None;
    }
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tinyssh-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let id = common::keygen(&dir.join("id"));
    common::keygen(&dir.join("other"));
    common::keygen_raw(&dir.join("p256"), "ecdsa", "256");
    common::keygen_raw(&dir.join("ed25519"), "ed25519", "256");
    let mut config = Config::new(HostKey::generate().unwrap(), AuthorizedKeys::from(vec![id]));
    #[cfg(target_os = "linux")]
    {
        config.shell = Some("/bin/sh".into());
    }
    adjust(&mut config);
    let config: &'static Config = Box::leak(Box::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(tinyssh::serve(listener, config));
    Some(Fixture { dir, port })
}

/// Methods we can explicitly request, not necessarily enabled by default.
fn client_methods() -> Vec<&'static str> {
    let out = std::process::Command::new("ssh")
        .args(["-Q", "kex"])
        .output()
        .expect("ssh -Q kex");
    assert!(out.status.success(), "ssh -Q kex: {out:?}");
    let list = String::from_utf8_lossy(&out.stdout);
    let methods: Vec<&str> = [HYBRID, ECDH]
        .into_iter()
        .filter(|name| list.lines().any(|line| line.trim() == *name))
        .collect();
    assert!(!methods.is_empty(), "ssh has neither method: {list}");
    methods
}

impl Fixture {
    fn ssh(&self, key: &str, args: &[&str]) -> Command {
        let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let mut cmd = Command::new("ssh");
        cmd.env_remove("SSH_AUTH_SOCK")
            .args(["-F", null, "-p", &self.port.to_string(), "-i"])
            .arg(self.dir.join(key))
            .args([
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                &format!("UserKnownHostsFile={null}"),
                "-o",
                "LogLevel=ERROR",
                "-o",
                "ConnectTimeout=10",
            ]);
        cmd.args(args).kill_on_drop(true);
        cmd
    }

    async fn run(&self, key: &str, args: &[&str]) -> Output {
        let output = self.ssh(key, args).output();
        tokio::time::timeout(Duration::from_secs(60), output)
            .await
            .expect("ssh timed out")
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_reports_stdout_stderr_and_exit_status() {
    let Some(fx) = start(|_| {}).await else {
        return;
    };
    let (command, newline) = if cfg!(windows) {
        ("echo out&1>&2 echo err&exit /b 7", "\r\n")
    } else {
        ("echo out; echo err >&2; exit 7", "\n")
    };
    let out = fx.run("id", &["tester@127.0.0.1", command]).await;
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("out{newline}"),
        "{out:?}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!("err{newline}")),
        "{out:?}"
    );
    assert_eq!(out.status.code(), Some(7));
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_key_is_rejected() {
    let Some(fx) = start(|_| {}).await else {
        return;
    };
    // A P-384 key that is not authorized, and keys of other types.
    for key in ["other", "p256", "ed25519"] {
        let out = fx.run(key, &["tester@127.0.0.1", "true"]).await;
        assert_eq!(out.status.code(), Some(255), "{key}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Permission denied (publickey)"),
            "{key}: {out:?}"
        );
    }
}

/// `ssh -v` reports the selected method once per key exchange.
fn check_exchanges(out: &Output, expected: &str, minimum: usize) {
    let log = String::from_utf8_lossy(&out.stderr);
    let mut exchanges = 0;
    for line in log.lines() {
        if let Some((_, method)) = line.split_once("kex: algorithm: ") {
            assert_eq!(method.trim(), expected, "{log}");
            exchanges += 1;
        }
    }
    assert!(exchanges >= minimum, "expected at least {minimum}: {log}");
    if expected == HYBRID {
        assert!(!log.contains("not using a post-quantum"), "{log}");
    }
}

/// The client's first common method wins, both with its defaults and with
/// an explicit list. OpenSSH should not warn about the hybrid.
#[tokio::test(flavor = "multi_thread")]
async fn key_exchange_follows_client_preference() {
    let Some(fx) = start(|_| {}).await else {
        return;
    };
    let methods = client_methods();
    let config = fx.run("id", &["-G", "tester@127.0.0.1"]).await;
    assert!(config.status.success(), "ssh -G: {config:?}");
    let config = String::from_utf8_lossy(&config.stdout);
    let defaults = config
        .lines()
        .find_map(|line| line.strip_prefix("kexalgorithms "))
        .expect("ssh -G kexalgorithms");
    let expected = defaults
        .split(',')
        .find(|name| methods.contains(name))
        .unwrap_or_else(|| panic!("no common method in ssh defaults: {defaults}"));
    let target = ["-v", "tester@127.0.0.1", "exit 3"];
    let out = fx.run("id", &target).await;
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    check_exchanges(&out, expected, 1);
    // The client's order decides: the first of its methods that the server
    // has, wherever that is on the server's list.
    let mut offers: Vec<(String, &str)> = methods.iter().map(|m| (m.to_string(), *m)).collect();
    if methods.len() == 2 {
        offers.push((format!("{ECDH},{HYBRID}"), ECDH));
        offers.push((format!("{HYBRID},{ECDH}"), HYBRID));
    }
    // Use a method this client actually offers so ssh doesn't reject the
    // option locally before it has talked to the server.
    if let Some(other) = defaults.split(',').find(|name| !methods.contains(name)) {
        offers.push((format!("{other},{}", methods.join(",")), methods[0]));
        let option = format!("KexAlgorithms={other}");
        let out = fx
            .run("id", &[&["-o", &option], &target[..]].concat())
            .await;
        assert_eq!(out.status.code(), Some(255), "{out:?}");
        let log = String::from_utf8_lossy(&out.stderr);
        assert!(
            log.contains(&format!("Their offer: {HYBRID},{ECDH}")),
            "{log}"
        );
    }
    for (offer, method) in offers {
        let option = format!("KexAlgorithms={offer}");
        let out = fx
            .run("id", &[&["-o", &option], &target[..]].concat())
            .await;
        assert_eq!(out.status.code(), Some(3), "{offer}: {out:?}");
        check_exchanges(&out, method, 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stdin_round_trip_with_rekeys_from_both_sides() {
    let input: Vec<u8> = (0..12 << 20)
        .map(|i: u32| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let command = if cfg!(windows) {
        r#"powershell.exe -NoLogo -NoProfile -NonInteractive -Command "[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput())""#
    } else {
        "cat"
    };
    // Each exchange resets both counters. Keep one limit above the entire
    // transfer so only the other side can initiate a rekey.
    for (server_limit, limit) in [(32 << 20, "RekeyLimit=1M"), (512 * 1024, "RekeyLimit=32M")] {
        let Some(fx) = start(|c| c.rekey_limit = server_limit).await else {
            return;
        };
        for method in client_methods() {
            let kex = format!("KexAlgorithms={method}");
            let mut child = fx
                .ssh(
                    "id",
                    &["-v", "-o", &kex, "-o", limit, "tester@127.0.0.1", command],
                )
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            let write = async {
                stdin.write_all(&input).await?;
                drop(stdin); // EOF for the remote process.
                Ok(())
            };
            let transfer = async { tokio::try_join!(write, child.wait_with_output()) };
            let ((), out) = tokio::time::timeout(Duration::from_secs(120), transfer)
                .await
                .expect("ssh timed out")
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(0),
                "{method}: {limit}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                out.stdout == input,
                "{method}: {limit}: echoed data differs"
            );
            check_exchanges(&out, method, 2);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn large_output_survives_server_rekeys() {
    let Some(fx) = start(|c| c.rekey_limit = 1 << 20).await else {
        return;
    };
    let command = if cfg!(windows) {
        r#"powershell.exe -NoLogo -NoProfile -NonInteractive -Command "$o = [Console]::OpenStandardOutput(); $b = New-Object byte[] 1000000; for ($i = 0; $i -lt 40; $i++) { $o.Write($b, 0, $b.Length) }; [Console]::Error.WriteLine('done')""#
    } else {
        "head -c 40000000 /dev/zero; echo done >&2"
    };
    let out = fx.run("id", &["tester@127.0.0.1", command]).await;
    assert_eq!(
        out.stdout.len(),
        40_000_000,
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.iter().all(|&b| b == 0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("done"));
    assert_eq!(out.status.code(), Some(0));
}

#[tokio::test(flavor = "multi_thread")]
async fn interactive_pty_session() {
    let Some(fx) = start(|_| {}).await else {
        return;
    };
    let mut child = fx
        .ssh("id", &["-tt", "tester@127.0.0.1"])
        .env("TERM", "xterm-256color")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let command: &[u8] = if cfg!(windows) {
        b"echo TINYSSH-%OS%&exit 5\r\n"
    } else {
        b"tty | sed 's/^/TTY=/'; echo \"TERM=$TERM\"; exit 5\n"
    };
    stdin.write_all(command).await.unwrap();
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .expect("timed out")
        .unwrap();
    drop(stdin);
    let text = String::from_utf8_lossy(&out.stdout);
    if cfg!(windows) {
        assert!(text.contains("TINYSSH-Windows_NT"), "{out:?}");
        assert!(text.contains("\x1b["), "{out:?}");
    } else {
        assert!(text.contains("TTY=/dev/pts/"), "{out:?}");
        assert!(text.contains("TERM=xterm-256color"), "{out:?}");
    }
    assert_eq!(out.status.code(), Some(5), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_shell_is_reported() {
    let Some(fx) = start(|c| c.shell = Some("/nonexistent/shell".into())).await else {
        return;
    };
    let out = fx.run("id", &["tester@127.0.0.1", "true"]).await;
    assert_eq!(out.status.code(), Some(127));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot start session"),
        "{out:?}"
    );
}

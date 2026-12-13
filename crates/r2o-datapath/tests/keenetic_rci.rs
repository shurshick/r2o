use r2o_datapath::platform::{PolicyMonitor, RciRead, read_dns_status_rci, read_log_rci};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;
use std::{env, fs};

// Изолируем PATH и настройки от параллельных тестов и проверяем настоящую
// границу процесса curl, включая stdin, аргументы и POST журнала.
#[test]
fn rci_token() {
    if env::var("R2O_TEST_RCI_CHILD").as_deref() == Ok("panel") {
        let path = "state/rci.token";
        let read = || assert!(matches!(read_log_rci(), RciRead::Snapshot(_)));
        read();
        fs::write(path, "fixture.test+/==").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        read();
        fs::write(path, "invalid header").unwrap();
        assert!(matches!(read_log_rci(), RciRead::Unsupported));
        fs::remove_file(path).unwrap();
        read();
        assert_eq!(
            fs::read_to_string("calls").unwrap(),
            "legacy\nlog\nlegacy\n"
        );
        return;
    }
    if env::var_os("R2O_TEST_RCI_CHILD").is_some() {
        let snapshot = |response| matches!(response, RciRead::Snapshot(_));
        assert!(snapshot(read_dns_status_rci()));
        assert!(snapshot(read_log_rci()));
        assert_eq!(&*PolicyMonitor::configured().unwrap().refresh(), &[0xabc]);

        fs::write("token", "rotated\n").unwrap();
        assert!(snapshot(read_log_rci()));
        for invalid in ["", " ", "a\rb", "a\r\nX-Other: b", &"x".repeat(1025)] {
            fs::write("token", invalid).unwrap();
            assert!(matches!(read_log_rci(), RciRead::Unsupported));
        }
        fs::write("token", "rotated").unwrap();
        fs::set_permissions("token", fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(read_dns_status_rci(), RciRead::Unsupported));
        fs::remove_file("token").unwrap();
        assert!(matches!(read_log_rci(), RciRead::Unsupported));
        symlink("curl", "token").unwrap();
        assert!(matches!(read_log_rci(), RciRead::Unsupported));
        assert_eq!(
            fs::read_to_string("calls").unwrap(),
            "dns\nlog\npolicy\nlog\n"
        );
        return;
    }

    let dir = env::temp_dir().join(format!("r2o-rci-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let token = dir.join("token");
    fs::write(&token, "fixture.test+/==\r\n").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let curl = dir.join("curl");
    fs::write(&curl, r#"#!/bin/sh
set -eu
case "$*" in *fixture.test*|*rotated*|*X-Ndma-Tkn*) exit 1 ;; esac
case "$*" in
    *'--header @-'*) ;;
    *) [ "$R2O_TEST_RCI_CHILD" = panel ] && [ ! -e state/rci.token ] || exit 2
       echo legacy >> calls
       printf '[]\n200'
       exit 0 ;;
esac
IFS= read -r line
if [ -f calls ] && [ "$(wc -l < calls)" -ge 3 ]; then
    [ "$line" = 'X-Ndma-Tkn: rotated' ]
else
    [ "$line" = 'X-Ndma-Tkn: fixture.test+/==' ]
fi
case "$*" in
    *'/rci/show/dns-proxy') echo dns >>calls; echo '{"proxy-status":[{"proxy-name":"System","proxy-config":""}]}' ;;
    *'-d {"once":true,"max-lines":128} http://127.0.0.1:79/rci/show/log') echo log >>calls; echo '[]' ;;
    *'/rci/show/ip/policy') echo policy >>calls; echo '{"policy":[{"name":"Office","mark":"0xabc"}]}' ;;
    *) exit 3 ;;
esac
printf 200
"#).unwrap();
    fs::set_permissions(curl, fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = Command::new(env::current_exe().unwrap());
    child
        .args(["--exact", "rci_token"])
        .current_dir(&dir)
        .env("R2O_DIR", &dir)
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env("KEENETIC_POLICY_MODE", "include")
        .env("KEENETIC_POLICY", "Office")
        .env_remove("R2O_POLICY_HELPER");
    fs::create_dir(dir.join("state")).unwrap();
    let panel = child
        .env("R2O_TEST_RCI_CHILD", "panel")
        .env_remove("R2O_RCI_TOKEN_FILE")
        .status()
        .unwrap();
    assert!(panel.success());
    fs::remove_file(dir.join("calls")).unwrap();
    let status = child
        .env("R2O_TEST_RCI_CHILD", "explicit")
        .env("R2O_RCI_TOKEN_FILE", token)
        .status()
        .unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert!(status.success());
}

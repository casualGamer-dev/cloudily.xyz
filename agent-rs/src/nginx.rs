//! nginx on this machine, as far as an unprivileged process can see it, and the request file a root helper acts on.
//! The agent never edits nginx. It reads /etc/nginx to tell the dashboard which domains this machine serves (so the Accelerator page can offer
//! "install here"), and after a signed command it drops `request` in its own folder; `cloudily-nginx.path` then starts the root helper
//! (packaging/nginx-apply.sh), which validates it again, edits, runs `nginx -t`, reloads, and writes `result` for the next status report.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use serde_json::{json, Value};

const BINARIES: [&str; 4] = ["/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/nginx/sbin/nginx", "/usr/bin/nginx"];
const MAX_FILES: usize = 300;
const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_SITES: usize = 200;

pub fn valid_key(k: &str) -> bool {
    (6..=64).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn valid_domain(d: &str) -> bool {
    d.len() <= 253
        && d.split('.').count() >= 2
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}

/// `server_name a.com www.a.com;` lines in every config file under `root` (symlinks followed, so sites-enabled works), plain host names only.
fn server_names(root: &Path) -> Vec<String> {
    let (mut stack, mut seen, mut names) = (vec![(root.to_path_buf(), 0u8)], 0usize, Vec::<String>::new());
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(meta) = fs::metadata(&p) else { continue };
            if meta.is_dir() && depth < 3 {
                stack.push((p, depth + 1));
            } else if meta.is_file() && meta.len() <= MAX_FILE_BYTES && seen < MAX_FILES {
                seen += 1;
                let Ok(text) = fs::read_to_string(&p) else { continue };
                for line in text.lines() {
                    let line = line.split('#').next().unwrap_or("").trim();
                    for stmt in line.split([';', '{', '}']) {           // "server { server_name a.com; }" on one line works too
                        let Some(rest) = stmt.trim().strip_prefix("server_name").filter(|r| r.starts_with([' ', '\t'])) else { continue };
                        for n in rest.split_whitespace() {
                            if valid_domain(n) && !names.iter().any(|x| x == n) && names.len() < MAX_SITES {
                                names.push(n.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    names.sort();
    names
}

fn managed_keys(root: &Path) -> Vec<String> {
    let mut keys: Vec<String> = fs::read_dir(root.join("snippets")).into_iter().flatten().flatten()
        .filter_map(|e| e.file_name().to_str()?.strip_prefix("cloudily-cdn-")?.strip_suffix(".conf").map(String::from))
        .filter(|k| valid_key(k)).collect();
    keys.sort();
    keys
}

/// `nginx -V` prints its build options on stderr; the Accelerator needs `sub_filter` (ngx_http_sub_module). Some packages leave it out (Ubuntu's nginx-light).
pub fn parse_sub_filter(version_output: &str) -> bool {
    version_output.contains("--with-http_sub_module")
}

fn sub_filter_available() -> Option<bool> {
    let bin = BINARIES.iter().find(|b| Path::new(b).exists())?;
    let out = std::process::Command::new(bin).arg("-V").output().ok()?;
    Some(parse_sub_filter(&String::from_utf8_lossy(&out.stderr)) || parse_sub_filter(&String::from_utf8_lossy(&out.stdout)))
}

/// What the dashboard gets: whether nginx is here, the domains it serves, the sites we already installed, and the last helper result.
pub fn detect(etc_nginx: &Path, home: &Path) -> Value {
    let installed = BINARIES.iter().any(|b| Path::new(b).exists()) || etc_nginx.join("nginx.conf").exists();
    if !installed {
        return json!({"installed": false});
    }
    let result = fs::read(home.join("nginx/result")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).unwrap_or(Value::Null);
    json!({"installed": true, "sub_filter": sub_filter_available(), "sites": server_names(etc_nginx), "managed": managed_keys(etc_nginx), "result": result,
           "helper": Path::new("/usr/local/lib/cloudily/nginx-apply.sh").exists()})
}

static CACHE: Mutex<Option<(Instant, Value)>> = Mutex::new(None);

/// `detect` for every status report: reading the config tree again for each one is wasteful, so keep it for 30 s (a new request clears it).
pub fn cached(home: &Path) -> Value {
    let mut c = CACHE.lock().unwrap();
    if let Some((t, v)) = c.as_ref() {
        if t.elapsed() < Duration::from_secs(30) {
            return v.clone();
        }
    }
    let v = detect(Path::new("/etc/nginx"), home);
    *c = Some((Instant::now(), v.clone()));
    v
}

/// Drops the request the root helper picks up. `action` is "apply" or "remove". Refuses anything the helper would refuse.
pub fn request(home: &Path, action: &str, key: &str, domain: &str) -> Result<(), String> {
    if !matches!(action, "apply" | "remove") || !valid_key(key) || !valid_domain(domain) {
        return Err("invalid nginx request".into());
    }
    let dir: PathBuf = home.join("nginx");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    if dir.join("request").exists() {
        return Err("an nginx change is already waiting".into());
    }
    let _ = fs::remove_file(dir.join("result"));
    let tmp = dir.join("request.tmp");
    fs::write(&tmp, format!("action={action}\nkey={key}\ndomain={domain}\n")).map_err(|e| e.to_string())?;
    fs::rename(&tmp, dir.join("request")).map_err(|e| e.to_string())?;     // appears whole: the path unit fires when it exists
    *CACHE.lock().unwrap() = None;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("cloudily-nginx-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn validators_match_the_helper() {
        assert!(valid_key("aB3_-xYz12") && !valid_key("ab") && !valid_key("a b c d e f") && !valid_key("../../etc"));
        assert!(valid_domain("www.example.com") && !valid_domain("localhost") && !valid_domain("a.com;rm") && !valid_domain("-a.com") && !valid_domain("A.com"));
    }

    #[test]
    fn reads_the_sub_filter_flag_from_nginx_v() {
        assert!(parse_sub_filter("configure arguments: --with-http_ssl_module --with-http_sub_module --with-threads"));
        assert!(!parse_sub_filter("nginx version: nginx/1.18.0 (Ubuntu)
configure arguments: --with-http_ssl_module --with-threads"));
    }

    #[test]
    fn finds_server_names_and_installed_sites() {
        let root = tmp("detect");
        fs::create_dir_all(root.join("conf.d")).unwrap();
        fs::create_dir_all(root.join("snippets")).unwrap();
        fs::write(root.join("nginx.conf"), "http { include conf.d/*.conf; }\n").unwrap();
        fs::write(root.join("conf.d/a.conf"), "server {\n  server_name www.example.com example.com _ *.wild.com ~^re\\d+$; # old.example.com\n}\nserver { server_name other.org; }\n").unwrap();
        fs::write(root.join("snippets/cloudily-cdn-site_key_123.conf"), "x").unwrap();
        let v = detect(&root, &root);
        assert_eq!(v["installed"], true);
        assert_eq!(v["sites"], json!(["example.com", "other.org", "www.example.com"]));
        assert_eq!(v["managed"], json!(["site_key_123"]));
    }

    #[test]
    fn request_file_is_whole_valid_and_not_stacked() {
        let home = tmp("req");
        assert!(request(&home, "rm -rf", "site_key_123", "www.example.com").is_err());
        assert!(request(&home, "apply", "site_key_123", "www.example.com;x").is_err());
        request(&home, "apply", "site_key_123", "www.example.com").unwrap();
        assert_eq!(fs::read_to_string(home.join("nginx/request")).unwrap(), "action=apply\nkey=site_key_123\ndomain=www.example.com\n");
        assert!(request(&home, "remove", "site_key_123", "www.example.com").is_err());   // the helper has not picked up the first one yet
    }
}

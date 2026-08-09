use anyhow::{anyhow, Result};
use std::path::{Path, PathBuf};
use tokio::{
    fs::File,
    io::{AsyncBufReadExt, BufReader},
};

use crate::models::{Permission, User, UserSource};

pub const REGISTRY_HTPASSWD_PATH: &str = "/etc/ret2shell/registry.htpasswd";

#[derive(Debug, Clone)]
pub struct Htpasswd {
    path: PathBuf,
}

impl Default for Htpasswd {
    fn default() -> Self {
        Self {
            path: PathBuf::from(REGISTRY_HTPASSWD_PATH),
        }
    }
}

impl Htpasswd {
    pub async fn load() -> Result<Self> {
        Self::load_from_path(REGISTRY_HTPASSWD_PATH).await
    }

    pub async fn load_from_path(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            path: path.as_ref().to_path_buf(),
        })
    }

    pub async fn user(&self, username: &str) -> Result<Option<User>> {
        let file = match File::open(&self.path).await {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut lines = BufReader::new(file).lines();
        let mut line_number = 0;

        while let Some(line) = lines.next_line().await? {
            line_number += 1;
            if let Some((entry_username, hash)) = Self::parse_entry(&line, line_number)? {
                if entry_username == username {
                    return Ok(Some(User::from_htpasswd(entry_username, hash)));
                }
            }
        }

        Ok(None)
    }

    fn parse_entry(line: &str, line_number: usize) -> Result<Option<(&str, &str)>> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(None);
        }

        let (username, hash) = line
            .split_once(':')
            .ok_or_else(|| anyhow!("invalid registry.htpasswd entry on line {}", line_number))?;
        if username.is_empty() || hash.is_empty() {
            return Err(anyhow!(
                "invalid registry.htpasswd entry on line {}",
                line_number
            ));
        }

        if !(hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$"))
            || hash.len() != 60
        {
            return Err(anyhow!(
                "unsupported password hash for '{}' on line {} (only bcrypt is supported)",
                username,
                line_number
            ));
        }

        Ok(Some((username, hash)))
    }
}

impl User {
    pub(crate) fn from_htpasswd(account: &str, password: &str) -> Self {
        User {
            id: 0,
            account: account.to_owned(),
            nickname: account.to_owned(),
            password: password.to_owned(),
            email: String::new(),
            permissions: vec![Permission::Verified as i32, Permission::Game as i32],
            hidden: false,
            banned: false,
            source: UserSource::Htpasswd,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bcrypt_entries() {
        let hash = bcrypt::hash("secret", 4).unwrap();
        let line = format!("alice:{}", hash);
        let (_, parsed_hash) = Htpasswd::parse_entry(&line, 1).unwrap().unwrap();
        let user = User::from_htpasswd("alice", parsed_hash);

        assert!(crate::auth::verify_password("secret", &user.password, user.source).unwrap());
    }

    #[test]
    fn rejects_non_bcrypt_entries() {
        let error =
            Htpasswd::parse_entry("alice:$argon2id$v=19$m=1,t=1,p=1$a$hash", 1).unwrap_err();

        assert!(error.to_string().contains("only bcrypt is supported"));
    }
}

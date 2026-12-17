//! OpenSSH key lines: fingerprints (`SHA256:<base64, no padding>`, as
//! `ssh-keygen -lf` prints them) and authorized_keys options.

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest, Sha256};

/// The fingerprint of the first key in an OpenSSH public key file or
/// authorized_keys line: `[options] <type> <base64> [comment]`.
pub fn of_public_key(line: &str) -> Result<String> {
    let (_, rest) = split_options(line);
    let mut words = rest.split_whitespace();
    let kind = words.next().context("no key type found")?;
    if !is_key_type(kind) {
        bail!("{kind:?} is not an SSH key type");
    }
    let blob = words.next().context("key type without key data")?;
    let bytes = STANDARD
        .decode(blob)
        .context("key data is not valid base64")?;
    Ok(format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(Sha256::digest(&bytes))
    ))
}

pub fn is_key_type(word: &str) -> bool {
    word.starts_with("ssh-") || word.starts_with("ecdsa-") || word.starts_with("sk-")
}

/// An authorized_keys line split into its options field (empty if none) and
/// the rest. The options end at the first whitespace outside double quotes
/// (`command="echo hi"` has a space in it).
pub fn split_options(line: &str) -> (&str, &str) {
    let line = line.trim();
    if line.split_whitespace().next().is_none_or(is_key_type) {
        return ("", line);
    }
    // As sshd's sshkey_advance_past_options: `\"` is the only escape, and
    // only space and tab end the field.
    let mut quoted = false;
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' if chars.peek().is_some_and(|&(_, n)| n == '"') => {
                chars.next();
            }
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                return (&line[..i], line[i..].trim_start_matches([' ', '\t']));
            }
            _ => {}
        }
    }
    (line, "")
}

/// An options field as `(lowercase name, unquoted value)` pairs, or why sshd
/// would refuse the whole line. As sshd's opt_dequote: a value must be in
/// double quotes, `\"` is the only escape (any other backslash is kept), and
/// a comma or the end must follow each option.
pub fn parse_options(options: &str) -> Result<Vec<(String, Option<String>)>, String> {
    let mut out = Vec::new();
    let mut chars = options.chars().peekable();
    while chars.peek().is_some() {
        let mut name = String::new();
        while let Some(c) = chars.next_if(|&c| c != ',' && c != '=') {
            name.push(c);
        }
        let name = name.to_lowercase();
        if name.is_empty() {
            return Err("an empty option".into());
        }
        let value = if chars.next_if_eq(&'=').is_some() {
            if chars.next() != Some('"') {
                return Err(format!("{name}= has an unquoted value"));
            }
            let mut value = String::new();
            loop {
                match chars.next() {
                    None => return Err(format!("{name}= has no closing quote")),
                    Some('\\') if chars.next_if_eq(&'"').is_some() => value.push('"'),
                    Some('"') => break,
                    Some(c) => value.push(c),
                }
            }
            Some(value)
        } else {
            None
        };
        if !matches!(chars.next(), None | Some(',')) {
            return Err(format!("text follows option {name}"));
        }
        out.push((name, value));
    }
    Ok(out)
}

/// `SHA256:` followed by the 43 unpadded base64 characters of a SHA-256 digest.
pub fn validate(fingerprint: &str) -> Result<()> {
    let Some(digest) = fingerprint.strip_prefix("SHA256:") else {
        bail!("fingerprint {fingerprint:?} does not start with SHA256:");
    };
    match STANDARD_NO_PAD.decode(digest) {
        Ok(bytes) if bytes.len() == 32 => Ok(()),
        _ => bail!("fingerprint {fingerprint:?} is not a SHA-256 digest"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // tests/keys/bot.pub, fingerprint from `ssh-keygen -lf`.
    const BOT: &str = include_str!("../tests/keys/bot.pub");
    const BOT_FP: &str = "SHA256:GeFckfYlcmfNLAgcYlAa2UPEMEWiHnm5BHri4xz1Og0";

    #[test]
    fn matches_ssh_keygen() {
        assert_eq!(of_public_key(BOT).unwrap(), BOT_FP);
        let rsa = include_str!("../tests/keys/old.pub");
        assert_eq!(
            of_public_key(rsa).unwrap(),
            "SHA256:DikYEg3s9XkYXssC11Y5ekVtlgqQeCOp8Qv1wgGRKnY"
        );
    }

    #[test]
    fn skips_authorized_keys_options() {
        let line = format!("from=\"100.64.0.9\",restrict {BOT}");
        assert_eq!(of_public_key(&line).unwrap(), BOT_FP);
        let quoted = format!("command=\"echo \\\"ssh-rsa x\\\" ok\",no-pty {BOT}");
        assert_eq!(of_public_key(&quoted).unwrap(), BOT_FP);
    }

    #[test]
    fn parses_options() {
        let line = format!("no-pty,from=\"10.0.0.1,10.0.0.2\" {BOT}");
        let (options, _) = split_options(&line);
        assert_eq!(options, "no-pty,from=\"10.0.0.1,10.0.0.2\"");
        let pair = |n: &str, v: Option<&str>| (n.to_string(), v.map(String::from));
        assert_eq!(
            parse_options(options).unwrap(),
            [
                pair("no-pty", None),
                pair("from", Some("10.0.0.1,10.0.0.2"))
            ]
        );
        // A from= inside a command is part of the command, not an option.
        let tricky = r#"command="echo \"from=\\\"1.2.3.4\\\"\", ok",Restrict"#;
        assert_eq!(
            parse_options(tricky).unwrap(),
            [
                pair("command", Some(r#"echo "from=\\"1.2.3.4\\"", ok"#)),
                pair("restrict", None)
            ]
        );
        assert_eq!(split_options(BOT).0, "");
        assert!(parse_options("").unwrap().is_empty());
    }

    /// sshd's rules: only `\"` escapes, and only space or tab ends the field.
    #[test]
    fn parses_options_like_sshd() {
        let pair = |n: &str, v: &str| (n.to_string(), Some(v.to_string()));
        assert_eq!(
            parse_options(r#"command="a\b\nc""#).unwrap(),
            [pair("command", r"a\b\nc")]
        );
        // `\\"` is a literal backslash and then an escaped quote: still quoted.
        let line = format!("command=\"x\\\\\" y\" {BOT}");
        assert_eq!(split_options(&line).0, r#"command="x\\" y""#);
        let nbsp = format!("no-pty\u{a0}x\t{BOT}");
        assert_eq!(split_options(&nbsp).0, "no-pty\u{a0}x");
    }

    /// Lines sshd refuses outright, so no audit may call them `ok`.
    #[test]
    fn rejects_options_sshd_rejects() {
        for (options, why) in [
            ("from=1.2.3.4", "from= has an unquoted value"),
            (r#"from="1.2.3.4"x"#, "text follows option from"),
            (r#"command="x"#, "command= has no closing quote"),
            ("no-pty,,restrict", "an empty option"),
        ] {
            assert_eq!(parse_options(options), Err(why.to_string()), "{options}");
        }
        assert_eq!(parse_options("no-pty,").unwrap().len(), 1);
    }

    #[test]
    fn rejects_garbage() {
        assert!(of_public_key("").is_err());
        assert!(of_public_key("ssh-ed25519").is_err());
        assert!(of_public_key("ssh-ed25519 !!!").is_err());
    }

    #[test]
    fn validates_format() {
        assert!(validate(BOT_FP).is_ok());
        assert!(validate("MD5:aa:bb").is_err());
        assert!(validate("SHA256:short").is_err());
        assert!(validate(&format!("{BOT_FP}=")).is_err());
    }
}

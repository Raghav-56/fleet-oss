//! `fleet render --file`: how one account's managed block would change a real
//! authorized_keys file. Read-only: it works out the new text and reports what
//! differs and what sshd would do with the lines outside the block. It never
//! writes. A future `fleet apply` would write this same text.

use anyhow::{Result, bail};

use crate::fingerprint;
use crate::render::{BEGIN, BEGIN_LINE, Block, END, LineKind};

/// The file as `apply` would write it, and what changes.
pub struct Plan {
    /// The whole new file, byte for byte. Nothing writes it yet; a future
    /// `apply` will.
    #[allow(dead_code)]
    pub text: String,
    /// Whether `text` differs from the current file in any byte.
    pub changed: bool,
    /// 0-based line of the current file where the block starts, or where it
    /// would be appended.
    pub start: usize,
    /// The current block's lines (empty if the file has none).
    pub removed: Vec<String>,
    /// The new block's lines.
    pub added: Vec<String>,
    /// What the lines outside the block mean for the block's credentials.
    pub notes: Vec<String>,
}

impl Plan {
    pub fn report(&self) -> String {
        let mut out = String::new();
        if !self.changed {
            out.push_str("no change: the managed block is up to date.\n");
        } else if self.removed == self.added {
            out.push_str(&format!(
                "@@ line {}: only the managed block's line endings change @@\n",
                self.start + 1
            ));
        } else {
            let what = if self.removed.is_empty() {
                "append the managed block"
            } else {
                "replace the managed block"
            };
            out.push_str(&format!("@@ line {}: {what} @@\n", self.start + 1));
            for line in &self.removed {
                out.push_str(&format!("-{line}\n"));
            }
            for line in &self.added {
                out.push_str(&format!("+{line}\n"));
            }
        }
        for note in &self.notes {
            out.push_str(&format!("note: {note}\n"));
        }
        out.push_str("nothing was written.\n");
        out
    }
}

/// A line's text without its `\n` or `\r\n`.
fn content(segment: &str) -> &str {
    match segment.strip_suffix('\n') {
        Some(line) => line.strip_suffix('\r').unwrap_or(line),
        None => segment,
    }
}

/// A line's ending: `"\r\n"`, `"\n"`, or `""` for an unterminated last line.
fn ending(segment: &str) -> &str {
    &segment[content(segment).len()..]
}

/// Splice `block` into the authorized_keys text `current`: replace the one
/// managed block in place, or append one. Every line outside the block keeps
/// its bytes, ending included. Refuses a file whose markers don't form
/// exactly one block, or that has a line that looks like a marker but isn't
/// one exactly, rather than guess which lines fleet owns.
pub fn plan(current: &str, block: &Block) -> Result<Plan> {
    let bom = current.starts_with('\u{feff}');
    let body = current.strip_prefix('\u{feff}').unwrap_or(current);
    let segments: Vec<&str> = body.split_inclusive('\n').collect();
    let lines: Vec<&str> = segments.iter().map(|s| content(s)).collect();

    let mut begins = Vec::new();
    let mut ends = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if *line == BEGIN || *line == BEGIN_LINE {
            begins.push(i);
        } else if *line == END {
            ends.push(i);
        } else {
            let trimmed = line.trim();
            if trimmed.starts_with(BEGIN) || trimmed.starts_with(END) {
                bail!(
                    "line {}: {trimmed:?} looks like a fleet marker but isn't exactly one; fix the file by hand first",
                    i + 1
                );
            }
        }
    }
    let range = match (begins.as_slice(), ends.as_slice()) {
        ([], []) => None,
        (&[b], &[e]) if b < e => Some((b, e)),
        (&[b], &[e]) => bail!(
            "line {}: `{END}` comes before `{BEGIN}` on line {}; fix the file by hand first",
            e + 1,
            b + 1
        ),
        ([], &[e, ..]) => bail!("line {}: `{END}` without `{BEGIN}`", e + 1),
        (&[b, ..], []) => bail!("line {}: `{BEGIN}` without `{END}`", b + 1),
        _ => bail!(
            "more than one managed block (`{BEGIN}` on lines {}); fix the file by hand first",
            begins
                .iter()
                .map(|i| (i + 1).to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };

    // The new block's lines end like the old block's first line, or, when
    // appending, like the file's last terminated line.
    let last_ending = segments
        .iter()
        .rev()
        .map(|s| ending(s))
        .find(|e| !e.is_empty())
        .unwrap_or("\n");
    let (start, after, removed, eol, last) = match range {
        Some((b, e)) => (
            b,
            e + 1,
            lines[b..=e].iter().map(|l| l.to_string()).collect(),
            match ending(segments[b]) {
                "" => last_ending,
                eol => eol,
            },
            // A block that ends the file keeps that line's ending, even none.
            ending(segments[e]),
        ),
        None => (
            segments.len(),
            segments.len(),
            Vec::new(),
            last_ending,
            last_ending,
        ),
    };
    let added = block.lines.clone();
    let mut text = String::new();
    if bom {
        text.push('\u{feff}');
    }
    for segment in &segments[..start] {
        text.push_str(segment);
    }
    // Appending after an unterminated last line has to end that line first.
    if range.is_none() && segments.last().is_some_and(|s| ending(s).is_empty()) {
        text.push_str(eol);
    }
    for (k, line) in added.iter().enumerate() {
        text.push_str(line);
        text.push_str(
            if k + 1 == added.len() && after == segments.len() && range.is_some() {
                last
            } else {
                eol
            },
        );
    }
    for segment in &segments[after..] {
        text.push_str(segment);
    }
    let changed = text != current;

    // Key lines outside the block: (0-based line, fingerprint). Whether sshd
    // accepts each line's options is `fleet audit`'s job, not this preview's.
    let mut bom_keys = Vec::new();
    let outside: Vec<(usize, String)> = lines
        .iter()
        .enumerate()
        .filter(|&(i, _)| i < start || i >= after)
        .filter_map(|(i, line)| {
            let marked = (bom && i == 0) || line.starts_with('\u{feff}');
            let line = line.trim_start_matches('\u{feff}').trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let fp = fingerprint::of_public_key(line).ok()?;
            // sshd reads a BOM as part of the line, so the key on it never matches.
            if marked {
                bom_keys.push(i);
                return None;
            }
            Some((i, fp))
        })
        .collect();
    let mut notes = notes(block, &outside, start);
    for (k, i) in bom_keys.iter().enumerate() {
        notes.insert(
            k,
            format!(
                "line {} starts with a byte-order mark, which sshd reads as part of the line, so the key on it never matches",
                i + 1
            ),
        );
    }
    Ok(Plan {
        text,
        changed,
        start,
        removed,
        added,
        notes,
    })
}

/// "line 3:" or "lines 3, 7:".
fn at(lines: &[usize]) -> String {
    let numbers: Vec<String> = lines.iter().map(|i| (i + 1).to_string()).collect();
    let s = if lines.len() == 1 { "" } else { "s" };
    format!("line{s} {}:", numbers.join(", "))
}

fn notes(block: &Block, outside: &[(usize, String)], start: usize) -> Vec<String> {
    let mut notes = Vec::new();
    let mut claimed = vec![false; outside.len()];
    for credential in &block.credentials {
        let name = &credential.name;
        let Some(fp) = &credential.fingerprint else {
            notes.push(format!(
                "{name} has no fingerprint in credentials.toml, so this can't tell whether the file keeps its line"
            ));
            continue;
        };
        let here: Vec<usize> = outside
            .iter()
            .enumerate()
            .filter(|(_, (_, f))| f == fp)
            .map(|(k, (i, _))| {
                claimed[k] = true;
                *i
            })
            .collect();
        match credential.line {
            LineKind::Live => {
                for i in here {
                    let line = i + 1;
                    notes.push(if i < start {
                        format!(
                            "line {line}: {name} also appears before the managed block. sshd tries lines in order and uses the first that authorizes a connection, so this line, not the block, can decide what {name} may do. Remove it"
                        )
                    } else {
                        format!(
                            "line {line}: {name} also appears after the managed block. sshd can reach it for a connection the block's line refuses, so it can allow more than the grants. Remove it"
                        )
                    });
                }
            }
            LineKind::Unverified if !here.is_empty() => notes.push(format!(
                "{} {name} also appears outside the block, which only has it commented out because its grants are unverified; those lines, not fleet, decide whether {name} gets in",
                at(&here)
            )),
            LineKind::Unverified => notes.push(format!(
                "no line outside the managed block holds {name}, and its grants are unverified, so the block adds no working line for it"
            )),
            LineKind::External if !here.is_empty() => notes.push(format!(
                "{} holds {name} outside the block, since its public half is not in this repo; `fleet audit` checks those lines' options",
                at(&here)
            )),
            LineKind::External => notes.push(format!(
                "{name} is granted, but no line outside the managed block holds it, and its public half is not in this repo, so the block can't add it"
            )),
        }
    }
    let others = claimed.iter().filter(|c| !**c).count();
    if others > 0 {
        notes.push(format!(
            "{others} other key line(s) outside the block stay as they are; `fleet audit` says what they are"
        ));
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::BlockCredential;

    const BOT: &str = include_str!("../tests/keys/bot.pub");
    const OTHER: &str = include_str!("../tests/keys/stranger.pub");

    fn key(text: &str) -> String {
        let mut words = text.split_whitespace();
        format!("{} {}", words.next().unwrap(), words.next().unwrap())
    }

    fn fp(text: &str) -> String {
        fingerprint::of_public_key(text).unwrap()
    }

    fn begin() -> String {
        BEGIN_LINE.to_string()
    }

    /// A block with one line for `bot` of the given kind.
    fn block(kind: LineKind) -> Block {
        let line = match kind {
            LineKind::Live => format!("from=\"100.64.0.9\" {} fleet:bot", key(BOT)),
            LineKind::Unverified => format!("# unverified: {} fleet:bot", key(BOT)),
            LineKind::External => "# bot: public half not in this repo".to_string(),
        };
        Block {
            lines: vec![begin(), line, END.to_string()],
            credentials: vec![BlockCredential {
                name: "bot".into(),
                fingerprint: Some(fp(BOT)),
                line: kind,
            }],
        }
    }

    #[test]
    fn appends_a_block_after_the_existing_lines() {
        let current = format!("# mine\n{}", OTHER);
        let plan = plan(&current, &block(LineKind::Live)).unwrap();
        assert!(plan.changed);
        assert_eq!(plan.start, 2);
        assert!(plan.removed.is_empty());
        assert_eq!(
            plan.text,
            format!(
                "# mine\n{}{}\n",
                OTHER,
                block(LineKind::Live).lines.join("\n")
            )
        );
        assert_eq!(
            plan.notes,
            [
                "1 other key line(s) outside the block stay as they are; `fleet audit` says what they are"
            ]
        );
        let report = plan.report();
        assert!(
            report.starts_with("@@ line 3: append the managed block @@\n+# BEGIN fleet"),
            "{report}"
        );
        assert!(report.ends_with("nothing was written.\n"), "{report}");
    }

    #[test]
    fn replaces_the_block_in_place_and_keeps_the_rest() {
        let current = format!("# top\n{BEGIN}\nold line\n{END}\n{}", OTHER);
        let plan = plan(&current, &block(LineKind::Live)).unwrap();
        assert_eq!(plan.start, 1);
        assert_eq!(plan.removed, [BEGIN, "old line", END]);
        let lines: Vec<&str> = plan.text.lines().collect();
        assert_eq!(lines[0], "# top");
        assert_eq!(lines[1..4], block(LineKind::Live).lines);
        assert_eq!(lines[4], OTHER.trim_end());
        assert_eq!(lines.len(), 5);
    }

    #[test]
    fn its_own_output_needs_no_change() {
        let first = plan(OTHER, &block(LineKind::Live)).unwrap();
        let second = plan(&first.text, &block(LineKind::Live)).unwrap();
        assert!(!second.changed);
        assert_eq!(second.text, first.text);
        assert!(
            second.report().starts_with("no change"),
            "{}",
            second.report()
        );
    }

    #[test]
    fn an_empty_or_missing_file_gets_just_the_block() {
        let plan = plan("", &block(LineKind::Live)).unwrap();
        assert_eq!(plan.text, block(LineKind::Live).lines.join("\n") + "\n");
        assert!(plan.notes.is_empty(), "{:?}", plan.notes);
    }

    #[test]
    fn keeps_crlf_line_endings_and_a_bom() {
        let current = format!("\u{feff}# top\r\n{}\r\n", key(OTHER));
        let plan = plan(&current, &block(LineKind::Live)).unwrap();
        assert!(
            plan.text.starts_with("\u{feff}# top\r\n"),
            "{:?}",
            plan.text
        );
        assert!(
            plan.text.ends_with(&format!("{END}\r\n")),
            "{:?}",
            plan.text
        );
        assert!(
            !plan.text.replace("\r\n", "").contains('\n'),
            "{:?}",
            plan.text
        );
    }

    #[test]
    fn refuses_markers_that_are_not_one_block() {
        let refuse = |text: &str| {
            plan(text, &block(LineKind::Live))
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };
        assert!(refuse(&format!("{BEGIN}\nx\n")).contains("line 1: `# BEGIN fleet` without"));
        assert!(refuse(&format!("x\n{END}\n")).contains("line 2: `# END fleet` without"));
        assert!(refuse(&format!("{END}\n{BEGIN}\n")).contains("comes before"));
        assert!(
            refuse(&format!("{BEGIN}\n{END}\n{BEGIN}\n{END}\n"))
                .contains("more than one managed block (`# BEGIN fleet` on lines 1, 3)")
        );
    }

    #[test]
    fn warns_about_a_managed_key_outside_the_block() {
        let before = format!("{}{BEGIN}\n{END}\n", BOT);
        let notes = plan(&before, &block(LineKind::Live)).unwrap().notes;
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].starts_with("line 1: bot also appears before the managed block"),
            "{notes:?}"
        );

        let after = format!("{BEGIN}\n{END}\n{}", BOT);
        let notes = plan(&after, &block(LineKind::Live)).unwrap().notes;
        assert!(
            notes[0]
                .starts_with("line 3: bot also appears after the managed block. sshd can reach it"),
            "{notes:?}"
        );

        // A BOM makes sshd misread the first line, so its key doesn't count.
        let bom = format!("\u{feff}{BOT}");
        let notes = plan(&bom, &block(LineKind::Live)).unwrap().notes;
        assert!(
            notes[0].starts_with("line 1 starts with a byte-order mark"),
            "{notes:?}"
        );
        assert_eq!(notes.len(), 1, "{notes:?}");

        // A mark on a later line breaks that line too.
        let later = format!("{BEGIN}\n{END}\n\u{feff}{BOT}");
        let notes = plan(&later, &block(LineKind::Live)).unwrap().notes;
        assert_eq!(
            notes,
            [
                "line 3 starts with a byte-order mark, which sshd reads as part of the line, so the key on it never matches"
            ]
        );

        // Appending puts every existing line before the block.
        let notes = plan(BOT, &block(LineKind::Live)).unwrap().notes;
        assert!(
            notes[0].starts_with("line 1: bot also appears before"),
            "{notes:?}"
        );
    }

    #[test]
    fn explains_unverified_and_external_credentials() {
        let with = plan(BOT, &block(LineKind::External)).unwrap().notes;
        assert_eq!(
            with,
            [
                "line 1: holds bot outside the block, since its public half is not in this repo; `fleet audit` checks those lines' options"
            ]
        );
        let without = plan(OTHER, &block(LineKind::External)).unwrap().notes;
        assert!(
            without[0]
                .starts_with("bot is granted, but no line outside the managed block holds it"),
            "{without:?}"
        );
        assert!(without[1].starts_with("1 other key line(s)"), "{without:?}");

        let kept = plan(BOT, &block(LineKind::Unverified)).unwrap().notes;
        assert!(
            kept[0].starts_with(
                "line 1: bot also appears outside the block, which only has it commented out"
            ),
            "{kept:?}"
        );
        // Every outside line counts, not just the first.
        let twice = format!("from=\"10.0.0.1\" {BOT}from=\"10.0.0.2\" {BOT}");
        let both = plan(&twice, &block(LineKind::Unverified)).unwrap().notes;
        assert!(
            both[0].starts_with("lines 1, 2: bot also appears outside"),
            "{both:?}"
        );
        let gone = plan("", &block(LineKind::Unverified)).unwrap().notes;
        assert!(
            gone[0].starts_with("no line outside the managed block holds bot"),
            "{gone:?}"
        );
    }

    #[test]
    fn a_near_marker_is_refused_not_guessed() {
        for near in [
            format!("  {BEGIN}\nmine\n {END}\n"),
            format!("{BEGIN}\nx\n{END}  \n"),
            "# BEGIN fleetwood\n".to_string(),
            format!("{BEGIN}  \nmine\n{END}\n"),
            format!("{BEGIN} notes \nmine\n{END}\n"),
            "# END fleet notes\n".to_string(),
        ] {
            let err = plan(&near, &block(LineKind::Live))
                .err()
                .map(|e| e.to_string());
            assert!(
                err.as_deref()
                    .is_some_and(|e| e.contains("looks like a fleet marker")),
                "{near:?}: {err:?}"
            );
        }
    }

    #[test]
    fn keeps_every_other_byte() {
        // Mixed endings and an unterminated line after the block.
        let current = format!("# a\r\n{BEGIN}\r\nold\r\n{END}\r\n# b\n# c");
        let plan = plan(&current, &block(LineKind::Live)).unwrap();
        let block_text = block(LineKind::Live).lines.join("\r\n");
        assert_eq!(plan.text, format!("# a\r\n{block_text}\r\n# b\n# c"));

        // A file already holding the block, unterminated at the end, is unchanged.
        let same = format!("# a\n{}", block(LineKind::Live).lines.join("\n"));
        let unchanged = super::plan(&same, &block(LineKind::Live)).unwrap();
        assert!(!unchanged.changed);
        assert_eq!(unchanged.text, same);
    }

    #[test]
    fn appending_after_an_unterminated_line_ends_it_first() {
        let current = key(OTHER);
        let plan = plan(&current, &block(LineKind::Live)).unwrap();
        assert_eq!(
            plan.text,
            format!("{current}\n{}\n", block(LineKind::Live).lines.join("\n"))
        );
    }

    #[test]
    fn a_line_ending_change_is_reported_as_one() {
        let lines = block(LineKind::Live).lines;
        let current = format!("{}\r\n{}\n{}\r\n", lines[0], lines[1], lines[2]);
        let plan = plan(&current, &block(LineKind::Live)).unwrap();
        assert!(plan.changed);
        assert!(
            plan.report()
                .starts_with("@@ line 1: only the managed block's line endings change @@\n"),
            "{}",
            plan.report()
        );
    }

    #[test]
    fn a_credential_without_a_fingerprint_is_flagged() {
        let mut block = block(LineKind::External);
        block.credentials[0].fingerprint = None;
        let notes = plan(BOT, &block).unwrap().notes;
        assert!(notes[0].contains("has no fingerprint"), "{notes:?}");
    }
}

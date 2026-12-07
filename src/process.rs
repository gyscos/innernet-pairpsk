//! Running the innernet programs and the `link-apply` helper.

use anyhow::{Context, Error};
use std::{
    io::Write,
    process::{Command, ExitStatus, Stdio},
};

/// Runs `command` with `input` as its only line of stdin, and waits for it.
pub fn run_with_stdin(command: &mut Command, input: &str) -> Result<ExitStatus, Error> {
    let mut child = command
        .stdin(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", command.get_program().display()))?;
    let mut stdin = child.stdin.take().context("no stdin")?;
    let written = writeln!(stdin, "{input}");
    drop(stdin);
    let status = child.wait()?;
    written.context("writing to stdin")?;
    Ok(status)
}

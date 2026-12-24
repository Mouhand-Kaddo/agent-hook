//! Spots commands that run a download without anyone reading it first.

use crate::shell::{
    SimpleCmd, is_cmd_subst_token, parse_pipelines, parse_shell_c_flag, unwrap_command,
};

pub(crate) fn is_download(exe: &str) -> bool {
    matches!(exe, "curl" | "wget")
}

/// Whether the command takes its program from standard input.
pub(crate) fn executes_stdin(exe: &str, args: &[String]) -> bool {
    let has_operand = args
        .iter()
        .any(|a| !a.starts_with('-') && !a.starts_with('+'));
    match exe {
        "sh" | "bash" | "zsh" | "dash" | "ksh" => {
            let runs_c_string = args.iter().any(|a| parse_shell_c_flag(a).0);
            let reads_stdin = args.iter().any(|a| a == "-s" || a == "-");
            !runs_c_string && (reads_stdin || !has_operand)
        }
        "python" | "python3" | "perl" | "ruby" | "node" | "php" => {
            let inline_program = args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-c" | "-m" | "-e" | "-E" | "-p" | "-r" | "--eval" | "--print"
                )
            });
            !inline_program && !has_operand
        }
        _ => false,
    }
}

/// `bash <(curl …)`, `source <(curl …)`, `bash -c "$(curl …)"` and `eval "$(curl …)"`.
pub(crate) fn executes_substituted_download(exe: &str, args: &[String]) -> bool {
    let is_shell = matches!(exe, "sh" | "bash" | "zsh" | "dash" | "ksh");
    let runs_a_file = is_shell
        || matches!(
            exe,
            "source" | "." | "python" | "python3" | "perl" | "ruby" | "node" | "php"
        );
    let script = args.iter().find(|a| !a.starts_with(['-', '+']));
    if runs_a_file
        && let Some(inner) = script.and_then(|a| a.strip_prefix("<("))
        && downloads(inner.trim_end_matches(')'))
    {
        return true;
    }
    let runs_text = exe == "eval" || (is_shell && args.iter().any(|a| parse_shell_c_flag(a).0));
    runs_text
        && script.is_some_and(|text| {
            is_cmd_subst_token(text) && downloads(text.trim_start_matches(['$', '(', '`']))
        })
}

fn downloads(command: &str) -> bool {
    parse_pipelines(command)
        .iter()
        .flat_map(|pipeline| &pipeline.cmds)
        .any(|cmd: &SimpleCmd| unwrap_command(&cmd.tokens).is_some_and(|(exe, _)| is_download(exe)))
}

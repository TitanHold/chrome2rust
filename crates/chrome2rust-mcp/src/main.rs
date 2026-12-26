#![forbid(unsafe_code)]

use chrome2rust_mcp::{
    PolicyMode, SERVER_NAME, SERVER_VERSION, get_tools_manifest, run_stdio_server_with_policy_and_options,
};
use clap::Parser;
use std::path::PathBuf;
use std::process;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = SERVER_NAME,
    version = SERVER_VERSION,
    about = "Model Context Protocol (MCP) server for chrome2rust Chrome cache inspection and User Data forensics"
)]
struct Args {
    /// Print available tools in JSON schema format and exit
    #[arg(long)]
    tools: bool,

    /// Permit disk-writing tools (cache_extract, report, custody output_manifest, carve extract_dir) with confirm_destructive=true
    #[arg(long)]
    allow_mutating: bool,

    /// Permit dry_run=true previews of disk-writing tools while denying all live disk writes (-32003); overrides --allow-mutating
    #[arg(long)]
    dry_run_only: bool,

    /// Directory for persistent cross-process rollback snapshot authentication (optional)
    #[arg(long, value_name = "PATH")]
    rollback_dir: Option<PathBuf>,

    /// Forbid writes inside this directory (repeatable)
    #[arg(long = "protected-root", value_name = "PATH")]
    protected_roots: Vec<PathBuf>,

    /// Log level filter (sent to stderr)
    #[arg(long, default_value = "warn")]
    log_level: String,
}

fn main() {
    let args = Args::parse();

    if args.tools {
        let manifest = get_tools_manifest();
        println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
        process::exit(0);
    }

    let filter = EnvFilter::try_new(&args.log_level).unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();

    let policy = PolicyMode::from_flags(args.allow_mutating, args.dry_run_only);
    if let Err(e) =
        run_stdio_server_with_policy_and_options(policy, args.rollback_dir.as_deref(), &args.protected_roots)
    {
        eprintln!("[chrome2rust-mcp error] Server exited: {e}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_bin_parses_policy_flags_with_fail_safer_precedence() {
        let ro = Args::try_parse_from(["chrome2rust-mcp"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(ro.allow_mutating, ro.dry_run_only),
            PolicyMode::ReadOnlyOnly
        );
        assert!(ro.rollback_dir.is_none());

        let dry = Args::try_parse_from(["chrome2rust-mcp", "--dry-run-only"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(dry.allow_mutating, dry.dry_run_only),
            PolicyMode::DryRunOnly
        );

        let both = Args::try_parse_from(["chrome2rust-mcp", "--allow-mutating", "--dry-run-only"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(both.allow_mutating, both.dry_run_only),
            PolicyMode::DryRunOnly
        );

        let rw =
            Args::try_parse_from(["chrome2rust-mcp", "--allow-mutating", "--rollback-dir", "/tmp/c2r-rb"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(rw.allow_mutating, rw.dry_run_only),
            PolicyMode::AllowMutating
        );
        assert_eq!(rw.rollback_dir, Some(PathBuf::from("/tmp/c2r-rb")));
    }
}

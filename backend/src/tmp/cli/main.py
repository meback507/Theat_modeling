"""Threat Modeling Platform CLI (`tmp`) talking strictly over HTTP API (FR-I-1).

Commands: login, project create, input add, run start [--wait], run wait, export.
Requirements: FR-I-1, FR-O-1, NFR-12.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Any

import httpx
import yaml

from tmp.cli.client import (
    CliApiClient,
    CliCredentials,
    CliError,
    load_credentials,
    save_credentials,
)


def build_parser() -> argparse.ArgumentParser:
    """Build top-level `tmp` CLI argument parser (`08-API-SPEC.md` §12)."""
    parser = argparse.ArgumentParser(
        prog="tmp",
        description="Threat Modeling Platform CLI",
    )
    parser.add_argument("--version", action="version", version="tmp 0.1.0")
    parser.add_argument("--config", type=Path, default=None, help="Path to CLI credentials file")
    parser.add_argument("--server", default=None, help="Override server base URL")
    parser.add_argument("--token", default=None, help="Override API token")

    sub = parser.add_subparsers(dest="command", required=False)

    # tmp login --server URL --token TOKEN
    p_login = sub.add_parser("login", help="Authenticate and store API token")
    p_login.add_argument("--server", required=True, dest="login_server")
    p_login.add_argument("--token", required=True, dest="login_token")

    # tmp project create --file project.yaml
    p_proj = sub.add_parser("project", help="Project commands")
    proj_sub = p_proj.add_subparsers(dest="subcommand", required=True)
    p_proj_create = proj_sub.add_parser("create", help="Create project from YAML/JSON manifest")
    p_proj_create.add_argument("--file", type=Path, required=True)

    # tmp input add --project ID (--repo URL [--ref REF] | --zip FILE | --file FILE --kind KIND)
    p_inp = sub.add_parser("input", help="Input upload and registration commands")
    inp_sub = p_inp.add_subparsers(dest="subcommand", required=True)
    p_inp_add = inp_sub.add_parser("add", help="Register repository or upload ZIP/artifact input")
    p_inp_add.add_argument("--project", required=True)
    p_inp_add.add_argument("--repo", default=None)
    p_inp_add.add_argument("--ref", default=None)
    p_inp_add.add_argument("--zip", type=Path, default=None, dest="zip_file")
    p_inp_add.add_argument("--file", type=Path, default=None, dest="input_file")
    p_inp_add.add_argument("--kind", default=None)
    p_inp_add.add_argument("--approach", default="code")

    # tmp run start / wait
    p_run = sub.add_parser("run", help="Pipeline run commands")
    run_sub = p_run.add_subparsers(dest="subcommand", required=True)
    p_run_start = run_sub.add_parser("start", help="Start a threat modeling run")
    p_run_start.add_argument("--project", required=True)
    p_run_start.add_argument("--approach", default=None)
    p_run_start.add_argument("--wait", action="store_true", default=False)
    p_run_start.add_argument("--poll-interval", type=float, default=0.5)
    p_run_start.add_argument("--timeout", type=float, default=120.0)

    p_run_wait = run_sub.add_parser("wait", help="Poll an existing run until stopped/completed")
    p_run_wait.add_argument("--run", required=True)
    p_run_wait.add_argument("--poll-interval", type=float, default=0.5)
    p_run_wait.add_argument("--timeout", type=float, default=120.0)

    # tmp export --version VID --format F --out FILE
    p_exp = sub.add_parser("export", help="Export versioned threat register artifact")
    p_exp.add_argument("--version", required=True, dest="version_id")
    p_exp.add_argument("--format", required=True)
    p_exp.add_argument("--out", type=Path, required=True)
    p_exp.add_argument("--poll-interval", type=float, default=0.2)
    p_exp.add_argument("--timeout", type=float, default=30.0)

    return parser


def _write_json(stream: IO[str], data: Any) -> None:
    stream.write(json.dumps(data, indent=2) + "\n")


def main(
    argv: Sequence[str] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
) -> int:
    """Entry point for the `tmp` CLI (`08-API-SPEC.md` §12)."""
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(out)
        return 0

    try:
        if args.command == "login":
            creds = CliCredentials(server_url=args.login_server, token=args.login_token)
            with CliApiClient(creds, transport=transport) as client:
                identity = client.verify_login()
            saved = save_credentials(creds, config_path=args.config)
            _write_json(
                out,
                {
                    "status": "ok",
                    "server": creds.server_url,
                    "config_path": str(saved),
                    "user": identity,
                },
            )
            return 0

        creds = load_credentials(
            server=args.server,
            token=args.token,
            config_path=args.config,
        )
        with CliApiClient(creds, transport=transport) as client:
            if args.command == "project" and args.subcommand == "create":
                if not args.file.is_file():
                    raise CliError(f"Manifest file not found: {args.file}")
                manifest = yaml.safe_load(args.file.read_text(encoding="utf-8"))
                if not isinstance(manifest, dict):
                    raise CliError("Project manifest must be a YAML/JSON mapping object")
                _write_json(out, client.create_project(manifest))
                return 0

            if args.command == "input" and args.subcommand == "add":
                if args.repo:
                    res = client.add_repo_input(
                        project_id=args.project,
                        url=args.repo,
                        ref=args.ref,
                        approach=args.approach,
                    )
                elif args.zip_file is not None:
                    res = client.add_file_input(
                        project_id=args.project,
                        kind=args.kind or "zip",
                        file_path=args.zip_file,
                        approach=args.approach,
                    )
                elif args.input_file is not None:
                    if not args.kind:
                        raise CliError("--kind is required when uploading --file")
                    res = client.add_file_input(
                        project_id=args.project,
                        kind=args.kind,
                        file_path=args.input_file,
                        approach=args.approach,
                    )
                else:
                    raise CliError("Provide one of --repo, --zip, or --file")
                _write_json(out, res)
                return 0

            if args.command == "run" and args.subcommand == "start":
                started = client.start_run(project_id=args.project, approach=args.approach)
                if args.wait:
                    final = client.wait_for_run(
                        run_id=str(started["run_id"]),
                        poll_interval=args.poll_interval,
                        timeout=args.timeout,
                    )
                    _write_json(out, final)
                else:
                    _write_json(out, started)
                return 0

            if args.command == "run" and args.subcommand == "wait":
                final = client.wait_for_run(
                    run_id=args.run,
                    poll_interval=args.poll_interval,
                    timeout=args.timeout,
                )
                _write_json(out, final)
                return 0

            if args.command == "export":
                job = client.create_export(version_id=args.version_id, fmt=args.format)
                saved_doc = client.wait_and_download_export(
                    export_id=str(job["job_id"]),
                    out_path=args.out,
                    poll_interval=args.poll_interval,
                    timeout=args.timeout,
                )
                _write_json(out, saved_doc)
                return 0

    except (CliError, httpx.HTTPError, yaml.YAMLError, OSError) as exc:
        err.write(f"error: {exc}\n")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

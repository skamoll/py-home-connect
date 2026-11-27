"""CLI for py-home-connect."""

from __future__ import annotations

import argparse
import json
import os
import sys
import webbrowser
from dataclasses import asdict
from pathlib import Path

from .client import (
    HomeConnectClient,
    build_authorize_url,
    build_pkce_pair,
    is_hob_active,
    parse_hob_status,
)
from .monitor import HobMonitor, HobSession

DEFAULT_SESSION_PATH = Path.home() / ".config" / "py-home-connect" / "session.json"


def _load_session(client: HomeConnectClient, session_path: Path) -> bool:
    env_access = os.environ.get("HC_ACCESS_TOKEN", "").strip()
    env_refresh = os.environ.get("HC_REFRESH_TOKEN", "").strip()
    if env_access or env_refresh:
        client.restore_session(
            {
                "access_token": env_access,
                "refresh_token": env_refresh,
                "region": client.region,
            }
        )
        return True
    if session_path.exists():
        data = json.loads(session_path.read_text(encoding="utf-8"))
        client.restore_session(data)
        return True
    return False


def _save_session(client: HomeConnectClient, session_path: Path) -> None:
    session_path.parent.mkdir(parents=True, exist_ok=True)
    session_path.write_text(
        json.dumps(client.export_session(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="home-connect-cli", description="Lightweight Home Connect CLI")
    parser.add_argument("--region", default=os.environ.get("HC_REGION", "EU"), choices=("EU", "NA"))
    parser.add_argument(
        "--session",
        default=os.environ.get("HC_SESSION_FILE", str(DEFAULT_SESSION_PATH)),
        help="Path to OAuth session JSON file",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    lg = sub.add_parser("login", help="Authenticate via OAuth2 PKCE and save session")
    lg.add_argument("--no-browser", action="store_true", help="Do not open the browser automatically")
    lg.add_argument("--code", help="Optional authorization code or hcauth:// redirect URL")

    sub.add_parser("refresh", help="Refresh access_token using stored refresh_token")
    sub.add_parser("devices", help="List appliances via /api/homeappliances")
    sub.add_parser("paired", help="List paired appliances via services API")

    st = sub.add_parser("status", help="Get normalized status for all or one appliance")
    st.add_argument("--ha-id", help="Optional appliance haId")
    st.add_argument("--raw", action="store_true", help="Include raw status/settings keys")

    se = sub.add_parser("settings", help="Get settings for all or one appliance")
    se.add_argument("--ha-id", help="Optional appliance haId")

    ss = sub.add_parser("set-setting", help="Update a writable appliance setting")
    ss.add_argument("key", help="Setting key (e.g. BSH.Common.Setting.ChildLock)")
    ss.add_argument("value", help="JSON value (e.g. true, false, 2, '\"BSH.Common.EnumType.PowerState.Off\"')")
    ss.add_argument("--ha-id", help="Optional appliance haId")

    pr = sub.add_parser("programs", help="Get available and active programs")
    pr.add_argument("--ha-id", help="Optional appliance haId")

    sp = sub.add_parser("stop-program", help="Stop the active program")
    sp.add_argument("--ha-id", help="Optional appliance haId")

    ev = sub.add_parser("events", help="Stream live SSE events")
    ev.add_argument("--ha-id", help="Optional appliance haId")

    mon = sub.add_parser("monitor", help="Adaptive polling monitor for hobs")
    mon.add_argument("--ha-id", help="Optional appliance haId")
    mon.add_argument("--standby-interval", type=float, default=15.0)
    mon.add_argument("--active-interval", type=float, default=5.0)
    mon.add_argument("--output", help="Optional JSONL path to append completed sessions")

    args = parser.parse_args(argv)
    session_path = Path(args.session).expanduser()

    with HomeConnectClient(region=args.region) as client:
        if args.cmd == "login":
            verifier, challenge = build_pkce_pair()
            url = build_authorize_url(api_base=client.api_base, code_challenge=challenge)
            if not args.code:
                print(f"Open this URL in your browser and complete login:\n\n{url}\n")
                if not args.no_browser:
                    webbrowser.open(url)
                code_input = input("Paste the redirect URL (hcauth://...) or code: ").strip()
            else:
                code_input = args.code
            client.exchange_code(code_input, verifier)
            _save_session(client, session_path)
            print(f"Session saved to {session_path} (hc_id={client.hc_id})")
            return 0

        if not _load_session(client, session_path):
            print(
                f"No session found at {session_path}. Run 'home-connect-cli login' or set HC_ACCESS_TOKEN / HC_REFRESH_TOKEN.",
                file=sys.stderr,
            )
            return 2

        if args.cmd == "refresh":
            client.refresh_access_token()
            _save_session(client, session_path)
            print(f"Refreshed session saved to {session_path}")
            return 0

        if args.cmd == "paired":
            print(json.dumps(client.get_paired_appliances(), indent=2, ensure_ascii=False))
            return 0

        appliances = client.get_appliances()
        if args.cmd == "devices":
            out = [{k: v for k, v in asdict(a).items() if k != "raw"} for a in appliances]
            print(json.dumps(out, indent=2, ensure_ascii=False))
            return 0

        targets = [a for a in appliances if not getattr(args, "ha_id", None) or a.ha_id == args.ha_id]
        if not targets:
            print("No matching appliance found", file=sys.stderr)
            return 1

        if args.cmd == "status":
            out = []
            for a in targets:
                raw_st = client.get_status(a.ha_id)
                raw_set = client.get_settings(a.ha_id)
                snap = parse_hob_status(raw_st, raw_set)
                item: dict[str, object] = {
                    "ha_id": a.ha_id,
                    "name": a.name,
                    "active": is_hob_active(snap),
                    "operation_state": snap.operation_state,
                    "power_state": snap.power_state,
                    "child_lock": snap.child_lock,
                    "zones": {zid: asdict(z) for zid, z in snap.zones.items()},
                }
                if args.raw:
                    item["raw_status"] = snap.raw_status
                    item["raw_settings"] = snap.raw_settings
                out.append(item)
            print(json.dumps(out, indent=2, ensure_ascii=False))
            return 0

        if args.cmd == "settings":
            out = [{"ha_id": a.ha_id, "name": a.name, "settings": client.get_settings(a.ha_id)} for a in targets]
            print(json.dumps(out, indent=2, ensure_ascii=False))
            return 0

        if args.cmd == "set-setting":
            try:
                parsed_val = json.loads(args.value)
            except ValueError:
                parsed_val = args.value
            res = client.set_setting(targets[0].ha_id, args.key, parsed_val)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0

        if args.cmd == "programs":
            out = []
            for a in targets:
                out.append(
                    {
                        "ha_id": a.ha_id,
                        "name": a.name,
                        "programs": client.get_programs(a.ha_id),
                        "active": client.get_active_program(a.ha_id),
                    }
                )
            print(json.dumps(out, indent=2, ensure_ascii=False))
            return 0

        if args.cmd == "stop-program":
            res = client.stop_program(targets[0].ha_id)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0

        if args.cmd == "events":
            try:
                for ev_item in client.stream_events(getattr(args, "ha_id", None)):
                    print(json.dumps(ev_item, ensure_ascii=False), flush=True)
            except KeyboardInterrupt:
                return 0
            return 0

        if args.cmd == "monitor":
            dev = targets[0]
            monitor = HobMonitor(
                client,
                dev.ha_id,
                device_name=dev.name,
                standby_interval=args.standby_interval,
                active_interval=args.active_interval,
            )

            def _on_tick(snap, interval: float) -> None:
                active_zones = [
                    f"Z{zid}={z.power_level}"
                    for zid, z in snap.zones.items()
                    if z.is_active
                ]
                print(
                    f"[poll next={interval:.0f}s] op={snap.operation_state.rsplit('.', 1)[-1]} "
                    f"pwr={snap.power_state.rsplit('.', 1)[-1]} zones={active_zones}",
                    flush=True,
                )

            def _on_complete(sess: HobSession) -> None:
                payload = {k: v for k, v in asdict(sess).items() if not k.startswith("_")}
                line = json.dumps(payload, ensure_ascii=False)
                print(f"[session_done] {line}", flush=True)
                if args.output:
                    with open(args.output, "a", encoding="utf-8") as fh:
                        fh.write(line + "\n")

            try:
                monitor.run(on_tick=_on_tick, on_complete=_on_complete)
            except KeyboardInterrupt:
                return 0
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

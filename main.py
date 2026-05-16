from __future__ import annotations

import argparse

from creator_library import (
    BRAND_MIR,
    BRAND_OKUYOSHI,
    DB_PATH,
    STAGE_CONNECTED,
    STAGE_FOLLOWING_UP,
    STAGE_SAMPLE_REQUEST,
    VALID_BRANDS,
    add_creator,
    init_creator_library,
    list_creators,
    mark_connected,
    mark_following_up,
    mark_sample_request,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="达人库框架")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("init", help="初始化空的 SQLite 达人库")

    list_parser = subparsers.add_parser("list", help="查看达人库")
    list_parser.add_argument(
        "--brand",
        choices=VALID_BRANDS,
        help="只查看 MIR 或 OKUYOSHI",
    )
    list_parser.add_argument(
        "--stage",
        choices=[STAGE_FOLLOWING_UP, STAGE_CONNECTED, STAGE_SAMPLE_REQUEST],
        help="只查看某个状态",
    )

    add_parser = subparsers.add_parser("add", help="后续录入达人时使用")
    add_parser.add_argument(
        "--brand",
        choices=[BRAND_MIR, BRAND_OKUYOSHI],
        default=BRAND_MIR,
    )
    add_parser.add_argument(
        "--stage",
        choices=[STAGE_FOLLOWING_UP, STAGE_CONNECTED, STAGE_SAMPLE_REQUEST],
        default=STAGE_FOLLOWING_UP,
    )
    add_parser.add_argument("--name")
    add_parser.add_argument("--platform")
    add_parser.add_argument("--account")
    add_parser.add_argument("--profile-url")
    add_parser.add_argument("--contact-method")
    add_parser.add_argument("--contact-value")
    add_parser.add_argument("--category")
    add_parser.add_argument("--country-or-region")
    add_parser.add_argument("--followers", type=int)
    add_parser.add_argument("--gmv-range")
    add_parser.add_argument("--avg-video-views", type=int)
    add_parser.add_argument("--sample-status")
    add_parser.add_argument("--order-notes")
    add_parser.add_argument("--notes")

    connected_parser = subparsers.add_parser("mark-connected", help="把达人移动到已建联")
    connected_parser.add_argument("creator_id", type=int)

    following_parser = subparsers.add_parser("mark-following-up", help="把达人移动到跟进中")
    following_parser.add_argument("creator_id", type=int)

    sample_parser = subparsers.add_parser("mark-sample-request", help="把达人移动到样品申请")
    sample_parser.add_argument("creator_id", type=int)

    ui_parser = subparsers.add_parser("ui", help="启动本地 Web 管理界面")
    ui_parser.add_argument("--host", default="127.0.0.1")
    ui_parser.add_argument("--port", type=int, default=8000)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command in (None, "init"):
        db_path = init_creator_library()
        print(f"达人库已初始化：{db_path}")
        return

    init_creator_library()

    if args.command == "list":
        creators = list_creators(brand=args.brand, stage=args.stage)
        if not creators:
            print("达人库暂无信息。")
            return
        for creator in creators:
            print(creator)
        return

    if args.command == "add":
        creator = {
            "brand": args.brand,
            "stage": args.stage,
            "name": args.name,
            "platform": args.platform,
            "account": args.account,
            "profile_url": args.profile_url,
            "contact_method": args.contact_method,
            "contact_value": args.contact_value,
            "category": args.category,
            "country_or_region": args.country_or_region,
            "followers": args.followers,
            "gmv_range": args.gmv_range,
            "avg_video_views": args.avg_video_views,
            "sample_status": args.sample_status,
            "order_notes": args.order_notes,
            "notes": args.notes,
        }
        creator = {key: value for key, value in creator.items() if value is not None}
        creator_id = add_creator(**creator)
        print(f"达人已加入达人库，ID：{creator_id}")
        return

    if args.command == "mark-connected":
        mark_connected(args.creator_id)
        print(f"达人 {args.creator_id} 已移动到{STAGE_CONNECTED}。")
        return

    if args.command == "mark-following-up":
        mark_following_up(args.creator_id)
        print(f"达人 {args.creator_id} 已移动到{STAGE_FOLLOWING_UP}。")
        return

    if args.command == "mark-sample-request":
        mark_sample_request(args.creator_id)
        print(f"达人 {args.creator_id} 已移动到{STAGE_SAMPLE_REQUEST}。")
        return

    if args.command == "ui":
        from ui_app import run_server

        run_server(host=args.host, port=args.port)
        return

    raise SystemExit(f"未知命令：{args.command}")


if __name__ == "__main__":
    main()

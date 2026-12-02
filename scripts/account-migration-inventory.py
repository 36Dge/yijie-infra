"""Read-only FEAT-179 ledger inventory for the fixed development installation."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from urllib.parse import unquote, urlsplit
import uuid


INFRA = Path(__file__).resolve().parents[1]
DESKTOP = INFRA.parent / "yijie-desktop"
ACCOUNT = Path.home() / "Library/Application Support/ai.yijie.feat178/environment"
MAX_SAFE_INTEGER = 2**53 - 1


class InventoryError(Exception):
    pass


def snapshot(dsn_file, user, port, database, sql, variables):
    if dsn_file.resolve(strict=True) != dsn_file:
        raise InventoryError("数据库连接配置需要核对。")
    info = dsn_file.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise InventoryError("数据库连接配置的本机保护状态需要核对。")
    dsn = urlsplit(dsn_file.read_text().strip())
    if (dsn.scheme, dsn.hostname, dsn.port, dsn.path, dsn.username, dsn.query) != (
        "postgres", "127.0.0.1", port, "/" + database, user, "sslmode=disable"
    ) or not dsn.password or dsn.fragment:
        raise InventoryError("连接配置与本机服务不符。")
    args = ["psql", "-X", "-qAtw", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1",
            "-p", str(port), "-U", user, "-d", database]
    for name, value in variables.items():
        args.extend(["-v", f"{name}={value}"])
    transaction = ("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n"
                   "SET LOCAL search_path = pg_catalog, public;\nSET LOCAL TIME ZONE 'UTC';\n"
                   + sql + "\nROLLBACK;\n")
    run = subprocess.run(args, input=transaction, text=True, capture_output=True, timeout=25,
                         env={"PATH": os.environ["PATH"], "PGPASSWORD": unquote(dsn.password),
                              "PGCONNECT_TIMEOUT": "4", "PGSSLMODE": "disable",
                              "PGOPTIONS": "-c default_transaction_read_only=on -c statement_timeout=15000"})
    if run.returncode:
        raise InventoryError(f"{database} 只读查询失败，请核对服务与 schema。")
    if not run.stdout.strip():
        raise InventoryError(f"{database} 缺少匹配原始归属的账本。")
    return json.loads(run.stdout)


SOURCE_QUERY = INFRA.parent / "yijie-api/internal/modules/turncredits/sql/daily-migration-inventory.sql"

ACCOUNT_SQL = """
SELECT json_build_object(
  'installation_matches', (SELECT count(*)=1 AND bool_and(id=:'installation'::uuid) FROM yijie_local.installation),
  'verified_phone_subjects', (SELECT count(*) FROM personal_phone_subjects),
  'workspaces', (SELECT count(*) FROM personal_workspaces),
  'workspaces_with_original_award', (SELECT count(*) FROM personal_workspaces w
      JOIN demo_credit_accounts a ON (a.scope,a.owner_id,a.tenant_id)=(w.credit_scope,w.user_id,w.tenant_id)
      JOIN demo_credit_postings p ON p.scope=a.scope AND p.revision=1 AND p.posting_key='signup_award' AND p.delta=3000),
  'protected_sms_bindings', (SELECT count(*) FROM personal_sms_identity_binding),
  'shared_sms_reservations', (SELECT coalesce(sum(used),0) FROM personal_sms_budgets)
);
"""


def installation_id():
    installation = uuid.UUID(json.loads((ACCOUNT / "installation.json").read_text())["id"])
    if uuid.UUID((ACCOUNT / "account-db-bound").read_text().strip()) != installation:
        raise InventoryError("本机账号库安装标识不符。")
    return installation


def inventory():
    # The daily client and recorder use the original absolute Home spelling in the scope.
    host = DESKTOP / ".local/demo-fast/host-home"
    queue = host / "turn-credit-delivery.db"
    if not queue.exists() and (ACCOUNT/"active-account-cutover.json").is_file():
        run=str(uuid.UUID(json.loads((ACCOUNT/"active-account-cutover.json").read_bytes())["run"]))
        queue=host.parent/".account-archive"/run/"host-home"/"turn-credit-delivery.db"
    if not queue.is_file() or queue.resolve(strict=True) != queue:
        raise InventoryError("原日常 Host 或费用队列无法确认。")
    scope = uuid.uuid5(uuid.NAMESPACE_OID, "yijie-local-demo/" + str(host))
    source = snapshot(INFRA / "environments/local/generated/builtin-web/postgres-dsn",
                      "yijie", 5432, "yijie_api", SOURCE_QUERY.read_text().replace("$1::uuid", ":'scope'::uuid"), {"scope": scope})
    revision = source["revision"]
    if not (source["opening_grants"] == source["first_revision"] == 1
            and source["posting_count"] == source["last_revision"] == revision <= MAX_SAFE_INTEGER
            and abs(source["balance_hundredths"]) <= MAX_SAFE_INTEGER
            and source["balance_hundredths"] == source["posting_sum_hundredths"]):
        raise InventoryError("原日常流水与余额或版本无法对账。")
    installation = installation_id()
    accounts = snapshot(ACCOUNT / "api-dsn", "yijie_personal", 19432, "yijie_personal_178",
                        ACCOUNT_SQL, {"installation": installation})
    if not accounts["installation_matches"]:
        raise InventoryError("账号数据库不属于原安装。")
    return {"source": source, "account_installation": accounts}


LOGIN_SQL = """
SELECT json_build_object(
    'verified_during_run', EXISTS(SELECT 1 FROM personal_sms_challenges c
        WHERE c.phone_key=s.phone_key AND c.phase='consumed'
          AND c.issued_at BETWEEN :'started'::timestamptz AND :'finished'::timestamptz),
    'opened_during_run', EXISTS(SELECT 1 FROM audit_logs l WHERE l.tenant_id=w.tenant_id
        AND l.actor_id=w.user_id::text AND l.action='personal_workspace.open' AND l.outcome='success'
        AND l.occurred_at BETWEEN :'started'::timestamptz AND :'finished'::timestamptz),
    'signup_awards', (SELECT count(*) FROM demo_credit_postings p WHERE p.scope=a.scope
        AND p.posting_key='signup_award' AND p.delta=3000 AND p.revision=1),
    'balance_hundredths', a.balance, 'revision', a.revision,
    'current_postings_match', (SELECT count(*)=a.revision AND max(p.revision)=a.revision AND sum(p.delta)=a.balance
        FROM demo_credit_postings p WHERE p.scope=a.scope),
    'login_postings_match', (SELECT count(*)=:'observed_revision'::bigint
        AND sum(p.delta)=:'observed_balance'::bigint FROM demo_credit_postings p
        WHERE p.scope=a.scope AND p.revision<=:'observed_revision'::bigint)
    /* recipient match */)
FROM personal_workspaces w
JOIN users u ON u.id=w.user_id AND u.status='active'
JOIN tenants t ON t.id=w.tenant_id AND t.status='active'
JOIN tenant_memberships m ON (m.user_id,m.tenant_id)=(w.user_id,w.tenant_id) AND m.status='active'
JOIN demo_credit_accounts a ON (a.scope,a.owner_id,a.tenant_id)=(w.credit_scope,w.user_id,w.tenant_id)
JOIN user_identities i ON i.user_id=w.user_id AND i.issuer='https://localhost:18443/realms/yijie-178'
JOIN personal_phone_subjects s ON s.subject::text=i.subject
WHERE w.user_id=:'owner'::uuid AND w.tenant_id=:'tenant'::uuid;
"""


def login_observation(run, recipient_proof):
    directory = ACCOUNT / "qualification" / str(run)
    records = {}
    times = {}
    for name in ("started", "account-login", "normal-exit"):
        path = directory / (name + ".json")
        info = path.stat()
        if (path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid() or info.st_mode & 0o077
                or info.st_nlink != 1 or info.st_size > 4096):
            raise InventoryError("账号验收回执不可用。")
        records[name] = json.loads(path.read_text())
        if records[name]["run"] != str(run):
            raise InventoryError("账号验收会话不匹配。")
        times[name] = datetime.fromtimestamp(info.st_mtime, timezone.utc)
    proof = records["account-login"]
    if (proof["route"] != "/chat" or records["normal-exit"].get("normal_exit") is not True
            or records["normal-exit"].get("exit_code") != 0 or (directory/"timeout.json").exists()
            or not times["started"] <= times["account-login"] <= times["normal-exit"]):
        raise InventoryError("登录或正常退出的证据不完整。")
    variables = {"started": times["started"].isoformat(), "finished": times["normal-exit"].isoformat(),
                 "owner": uuid.UUID(proof["user_id"]), "tenant": uuid.UUID(proof["tenant_id"]),
                 "observed_revision": int(proof["revision"]), "observed_balance": int(proof["balance_hundredths"])}
    sql = LOGIN_SQL
    if recipient_proof:
        variables["grant"] = recipient_proof
        sql = sql.replace("/* recipient match */", """,
            'designated_recipient_matches', EXISTS(SELECT 1 FROM personal_sms_recipient_grant_history g
            JOIN personal_sms_identity_binding b USING(campaign)
            WHERE g.id=:'grant'::uuid AND g.phone_key=s.phone_key AND g.units>0)""")
    result = snapshot(ACCOUNT / "api-dsn", "yijie_personal", 19432, "yijie_personal_178", sql, variables)
    if recipient_proof and not result["designated_recipient_matches"]:
        raise InventoryError("本次验号主体与指定接收方不匹配。")
    if not (result["verified_during_run"] and result["signup_awards"] == 1 and result["login_postings_match"]):
        raise InventoryError("本次原生登录与短信、空间或账本水位未能互相核对。")
    return {"login": result}


def private_json(path, limit=8192):
    info = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1
            or not 0 < info.st_size <= limit):
        raise InventoryError("受保护的复核记录无法确认。")
    return json.loads(path.read_bytes())


def recorded_approval(login, decision):
    marker = ACCOUNT / "active-account-cutover.json"
    if not marker.exists():
        return None
    active = private_json(marker)
    folder = ACCOUNT / "migrations" / str(uuid.UUID(active["run"]))
    binding_path = folder / "binding.json"
    binding = private_json(binding_path)
    if (binding["login"], binding["decision"]) != (str(login), str(decision)):
        return None
    consent = private_json(folder / "owner-approval.json")
    if (active != {"run": binding["run"], "manifest": consent["manifest"]}
            or any(consent[k] != binding[k] for k in ("run", "user", "tenant"))
            or consent["files"]["binding.json"] != hashlib.sha256(binding_path.read_bytes()).hexdigest()):
        raise InventoryError("原授权与迁移批次不符。")
    return binding, consent


def approved_wallet(binding, manifest):
    # A grant to the verified, stable phone subject survives OTP cleanup. This
    # path is used only after the operator's immutable manifest is established.
    sql = """SELECT json_build_object(
        'balance_hundredths',a.balance,'revision',a.revision,
        'published',EXISTS(SELECT 1 FROM personal_daily_cutovers c
            JOIN personal_credit_imports i USING(source_scope,source_key,user_id,tenant_id)
            WHERE c.run=:'batch'::uuid AND c.manifest=:'manifest' AND c.source_key=decode(:'source','hex')
              AND (c.user_id,c.tenant_id)=(w.user_id,w.tenant_id) AND i.target_scope=a.scope
              AND i.source_revision=:'revision'::bigint AND i.source_net=:'net'::bigint
              AND c.stage='published' AND i.published_revision IS NOT NULL),
        'installation',EXISTS(SELECT 1 FROM yijie_local.installation WHERE id=:'installation'::uuid),
        'journal',(SELECT count(*)=a.revision AND max(p.revision)=a.revision AND sum(p.delta)=a.balance
            FROM demo_credit_postings p WHERE p.scope=a.scope),
        'grant',(SELECT count(*)=1 FROM demo_credit_postings p WHERE p.scope=a.scope
            AND p.posting_key='signup_award' AND p.revision=1 AND p.delta=3000))
        FROM personal_workspaces w JOIN demo_credit_accounts a
          ON (a.scope,a.owner_id,a.tenant_id)=(w.credit_scope,w.user_id,w.tenant_id)
        JOIN user_identities i ON i.user_id=w.user_id AND i.issuer='https://localhost:18443/realms/yijie-178'
        JOIN personal_phone_subjects subject ON subject.subject::text=i.subject
        JOIN personal_sms_recipient_grant_history g ON g.phone_key=subject.phone_key AND g.id=:'decision'::uuid AND g.units>0
        JOIN personal_sms_identity_binding ib ON ib.campaign=g.campaign
        WHERE (w.user_id,w.tenant_id)=(:'owner'::uuid,:'tenant'::uuid);"""
    wallet = snapshot(
        ACCOUNT / "api-dsn", "yijie_personal", 19432, "yijie_personal_178", sql,
        dict(owner=uuid.UUID(binding["user"]), tenant=uuid.UUID(binding["tenant"]),
             decision=uuid.UUID(binding["decision"]), installation=installation_id(),
             batch=uuid.UUID(binding["run"]), manifest=manifest, source=binding["source"],
             revision=binding["preview"]["source_revision"], net=binding["preview"]["source_balance_hundredths"]),
    )
    if not (wallet["installation"] and wallet["journal"] and wallet["grant"]):
        raise InventoryError("已授权的账号、安装或账本记录不符。")
    return wallet


def preview_transfer(run, recipient_proof, approved=None):
    if approved is None:
        approved = recorded_approval(run, recipient_proof)
    if approved:
        binding, consent = approved
        target = approved_wallet(binding, consent["manifest"])
        if target["published"]:
            return {
                "preview_only": False, "already_published": True,
                "source_revision": binding["preview"]["source_revision"],
                "source_balance_hundredths": binding["preview"]["source_balance_hundredths"],
                "target_revision": target["revision"], "target_balance_hundredths": target["balance_hundredths"],
                "projected_balance_hundredths": target["balance_hundredths"],
            }
    else:
        target = login_observation(run, recipient_proof)["login"]
        if not target["current_postings_match"]:
            raise InventoryError("目标流水与账本不符。")
    source = inventory()["source"]
    total = source["balance_hundredths"] + target["balance_hundredths"]
    if abs(total) > MAX_SAFE_INTEGER:
        raise InventoryError("合并后的金额需要核对。")
    read_again = approved_wallet(binding, consent["manifest"]) if approved else login_observation(run, recipient_proof)["login"]
    if inventory()["source"] != source or read_again != target:
        raise InventoryError("预演期间账本水位发生变化，请重新盘点。")
    return {"preview_only": True, "already_published": False,
            "source_revision": source["revision"], "target_revision": target["revision"],
            "source_balance_hundredths": source["balance_hundredths"], "target_balance_hundredths": target["balance_hundredths"],
            "projected_balance_hundredths": total}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--login-run", type=uuid.UUID, help="Cross-check a completed native login with its account journal")
    parser.add_argument("--recipient-proof", type=uuid.UUID, help="Match the verified subject to the archived full-number operator decision")
    parser.add_argument("--preview-transfer", action="store_true", help="Calculate the reconciled T+D without reserving or posting points")
    options = parser.parse_args()
    if options.recipient_proof and not options.login_run:
        parser.error("--recipient-proof requires --login-run")
    if options.preview_transfer and not options.recipient_proof:
        parser.error("--preview-transfer requires the designated recipient's login and operator proof")
    try:
        if options.preview_transfer:
            report = preview_transfer(options.login_run, options.recipient_proof)
        elif options.login_run:
            report = login_observation(options.login_run, options.recipient_proof)
        else:
            report = inventory()
        print(json.dumps(report, indent=2))
    except InventoryError as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit("本机盘点输入或数据库不可用。")

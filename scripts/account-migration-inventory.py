"""Read-only FEAT-179 ledger inventory for the fixed development installation."""

import argparse
from datetime import datetime, timezone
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


SOURCE_SQL = """
SELECT json_build_object(
  'source_identity_digest', encode(sha256(convert_to(concat_ws('/','yijie-demo-ledger-v1',
    (SELECT system_identifier::text FROM pg_control_system()),current_database(),a.scope::text),'UTF8')),'hex'),
  'balance_hundredths', a.balance, 'revision', a.revision,
  'posting_count', p.n, 'posting_sum_hundredths', p.total, 'first_revision', p.first_rev,
  'last_revision', p.last_rev, 'opening_grants', p.grants,
  'posting_digest', p.digest,
  'accounting_facts_digest', facts.digest,
  'turns', (SELECT count(*) FROM demo_credit_turns WHERE scope=a.scope),
  'operations', (SELECT count(*) FROM demo_credit_operations WHERE scope=a.scope),
  'operations_without_receipt', (SELECT count(*) FROM demo_credit_operations WHERE scope=a.scope AND receipt IS NULL),
  'receipts', (SELECT count(*) FROM demo_credit_receipts WHERE scope=a.scope),
  'child_allocations', (SELECT count(*) FROM demo_credit_child_allocations WHERE scope=a.scope),
  'command_links', (SELECT count(*) FROM demo_credit_command_links WHERE scope=a.scope)
)
FROM demo_credit_accounts a
CROSS JOIN LATERAL (
  SELECT count(*) AS n, sum(delta) AS total, min(revision) AS first_rev, max(revision) AS last_rev,
         count(*) FILTER (WHERE posting_key='initial_grant' AND revision=1) AS grants,
         encode(sha256(convert_to(string_agg(json_build_array(revision,posting_key,delta)::text,
                                             chr(10) ORDER BY revision),'UTF8')), 'hex') AS digest
  FROM demo_credit_postings WHERE scope=a.scope
) p
CROSS JOIN LATERAL (
  SELECT encode(sha256(convert_to(coalesce(string_agg(tag||':'||row_hash,chr(10) ORDER BY tag COLLATE "C",row_hash COLLATE "C"),''),'UTF8')),'hex') digest
  FROM (
    SELECT tag,encode(sha256(convert_to((body-'scope')::text,'UTF8')),'hex') row_hash FROM (
      SELECT 'turn' tag,to_jsonb(t) body FROM demo_credit_turns t WHERE t.scope=a.scope
      UNION ALL SELECT 'operation',to_jsonb(o) FROM demo_credit_operations o WHERE o.scope=a.scope
      UNION ALL SELECT 'receipt',to_jsonb(r) FROM demo_credit_receipts r WHERE r.scope=a.scope
      UNION ALL SELECT 'line',to_jsonb(l) FROM demo_credit_lines l WHERE l.scope=a.scope
      UNION ALL SELECT 'allocation',to_jsonb(c) FROM demo_credit_child_allocations c WHERE c.scope=a.scope
      UNION ALL SELECT 'link',to_jsonb(k) FROM demo_credit_command_links k WHERE k.scope=a.scope
    ) source_facts
  ) hashed
) facts
WHERE a.scope=:'scope'::uuid AND a.owner_id='12500000-0000-4000-8000-000000000001'
  AND a.tenant_id='12500000-0000-4000-8000-100000000001';
"""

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


def inventory():
    # The daily client and recorder use the original absolute Home spelling in the scope.
    host = DESKTOP / ".local/demo-fast/host-home"
    queue = host / "turn-credit-delivery.db"
    if not queue.is_file() or queue.resolve(strict=True) != queue:
        raise InventoryError("原日常 Host 或费用队列无法确认。")
    scope = uuid.uuid5(uuid.NAMESPACE_OID, "yijie-local-demo/" + str(host))
    source = snapshot(INFRA / "environments/local/generated/builtin-web/postgres-dsn",
                      "yijie", 5432, "yijie_api", SOURCE_SQL, {"scope": scope})
    revision = source["revision"]
    if not (source["opening_grants"] == source["first_revision"] == 1
            and source["posting_count"] == source["last_revision"] == revision <= MAX_SAFE_INTEGER
            and abs(source["balance_hundredths"]) <= MAX_SAFE_INTEGER
            and source["balance_hundredths"] == source["posting_sum_hundredths"]):
        raise InventoryError("原日常流水与余额或版本无法对账。")
    installation = uuid.UUID(json.loads((ACCOUNT / "installation.json").read_text())["id"])
    if uuid.UUID((ACCOUNT / "account-db-bound").read_text().strip()) != installation:
        raise InventoryError("本机账号库安装标识不符。")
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


def preview_transfer(run, recipient_proof):
    source = inventory()["source"]
    target = login_observation(run, recipient_proof)["login"]
    total = source["balance_hundredths"] + target["balance_hundredths"]
    if not target["current_postings_match"] or abs(total) > MAX_SAFE_INTEGER:
        raise InventoryError("目标流水或合并后的金额需要核对。")
    if inventory()["source"] != source or login_observation(run, recipient_proof)["login"] != target:
        raise InventoryError("预演期间账本水位发生变化，请重新盘点。")
    return {"preview_only": True, "source_revision": source["revision"], "target_revision": target["revision"],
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

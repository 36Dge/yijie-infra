"""Check the operator's durable read path in a disposable PostgreSQL database."""
import hashlib
import importlib.util
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch
import uuid

SCRIPTS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("inventory", SCRIPTS / "account-migration-inventory.py")
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


def run_check(root):
    ids = {key: str(uuid.uuid4()) for key in ("batch", "user", "tenant", "account", "source_scope", "phone_subject", "decision", "login", "installation")}
    ids.update(manifest="a" * 64, source="b" * 64)
    args = ["psql", "-XAtqw", "-h", str(root), "-U", "reviewer", "-d", "postgres", "-v", "ON_ERROR_STOP=1"]

    def sql(statement, variables):
        command = args.copy()
        for key, value in variables.items():
            command.extend(["-v", f"{key}={value}"])
        return subprocess.check_output(command, input=statement, text=True).strip()

    # The fixture models the stored approval, the unique signup posting and a
    # later expense. The expiring SMS table is empty throughout the check.
    sql("""
        CREATE SCHEMA yijie_local;
        CREATE TABLE yijie_local.installation(id uuid);
        CREATE TABLE personal_sms_challenges(issued_at timestamptz,phase text);
        CREATE TABLE personal_workspaces(user_id uuid,tenant_id uuid,credit_scope uuid);
        CREATE TABLE demo_credit_accounts(scope uuid,owner_id uuid,tenant_id uuid,balance bigint,revision bigint);
        CREATE TABLE demo_credit_postings(scope uuid,revision bigint,delta bigint,posting_key text);
        CREATE TABLE user_identities(user_id uuid,issuer text,subject text);
        CREATE TABLE personal_phone_subjects(subject uuid,phone_key text);
        CREATE TABLE personal_sms_recipient_grant_history(campaign text,phone_key text,id uuid,units int);
        CREATE TABLE personal_sms_identity_binding(campaign text);
        CREATE TABLE personal_daily_cutovers(run uuid,manifest text,source_scope uuid,source_key bytea,user_id uuid,tenant_id uuid,stage text);
        CREATE TABLE personal_credit_imports(source_scope uuid,source_key bytea,user_id uuid,tenant_id uuid,target_scope uuid,
            source_revision bigint,source_net bigint,published_revision bigint);
        INSERT INTO yijie_local.installation VALUES(:'installation');
        INSERT INTO personal_workspaces VALUES(:'user',:'tenant',:'account');
        INSERT INTO demo_credit_accounts VALUES(:'account',:'user',:'tenant',3450,3);
        INSERT INTO demo_credit_postings VALUES(:'account',1,3000,'signup_award'),(:'account',2,500,'import'),(:'account',3,-50,'new_task');
        INSERT INTO user_identities VALUES(:'user','https://localhost:18443/realms/yijie-178',:'phone_subject');
        INSERT INTO personal_phone_subjects VALUES(:'phone_subject','synthetic');
        INSERT INTO personal_sms_recipient_grant_history VALUES('local','synthetic',:'decision',1);
        INSERT INTO personal_sms_identity_binding VALUES('local');
        INSERT INTO personal_daily_cutovers VALUES(:'batch',:'manifest',:'source_scope',decode(:'source','hex'),:'user',:'tenant','published');
        INSERT INTO personal_credit_imports VALUES(:'source_scope',decode(:'source','hex'),:'user',:'tenant',:'account',1,500,2);
        """, ids)
    account = root / "environment"
    directory = account / "migrations" / ids["batch"]
    directory.mkdir(parents=True, mode=0o700)

    def record(path, value):
        path.write_text(json.dumps(value))
        return hashlib.sha256(path.read_bytes()).hexdigest()

    binding = dict(run=ids["batch"], user=ids["user"], tenant=ids["tenant"], source=ids["source"],
                   login=ids["login"], decision=ids["decision"], preview=dict(source_revision=1, source_balance_hundredths=500))
    digest = record(directory / "binding.json", binding)
    stamp = dict(run=binding["run"], user=binding["user"], tenant=binding["tenant"], manifest=ids["manifest"], files={"binding.json": digest})
    record(directory / "owner-approval.json", stamp)
    record(account / "active-account-cutover.json", dict(run=binding["run"], manifest=ids["manifest"]))
    record(account / "installation.json", dict(id=ids["installation"]))
    (account / "account-db-bound").write_text(ids["installation"])
    def local_snapshot(_, user, port, database, statement, variables):
        assert (user, port, database) == ("yijie_personal",19432,"yijie_personal_178")
        return json.loads(sql("BEGIN READ ONLY;\n" + statement + "\nROLLBACK;", variables))

    with patch.object(inventory, "ACCOUNT", account), patch.object(inventory, "snapshot", local_snapshot):
        result = inventory.preview_transfer(uuid.UUID(ids["login"]), uuid.UUID(ids["decision"]))
    assert result == dict(preview_only=False, already_published=True, source_revision=1, source_balance_hundredths=500,
                          target_revision=3, target_balance_hundredths=3450, projected_balance_hundredths=3450)
    assert sql("SELECT count(*) FROM personal_sms_challenges;", {}) == "0"


def main():
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix="yijie-review-", dir="/tmp")).resolve()
    data = root / "pg"
    subprocess.run(["initdb", "-D", data, "-U", "reviewer", "--no-locale",
                    "--auth-local=trust", "--auth-host=scram-sha-256"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["pg_ctl", "-D", data, "-l", root/"postgres.log", "-w", "-o",
                    f"-k {root} -h ''", "start"], check=True, stdout=subprocess.DEVNULL)
    try:
        run_check(root)
    finally:
        # Keep the owned data directory for inspection if a graceful stop fails.
        subprocess.run(["pg_ctl", "-D", data, "-m", "smart", "-w", "stop"], check=True, stdout=subprocess.DEVNULL)
        shutil.rmtree(root)
    print("PASS: approved batch verified with zero retained SMS challenges, later expense preserved, original source offline")


if __name__ == "__main__":
    main()

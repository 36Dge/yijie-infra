"""Exercise the exact source retirement SQL against a disposable database and original accounting snapshot."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

ROOT=Path(__file__).resolve().parents[2]
WS=ROOT.parent
ACCOUNT="yijie-feat178-accounts-account-db-1"
SOURCE="yijie-postgres"
tables=["demo_credit_"+v for v in ("accounts","postings","turns","operations","receipts","lines","command_links","child_allocations")]

def main():
    db="feat179_fence_"+uuid.uuid4().hex;run=str(uuid.uuid4())
    def sql(database,command,*args,want=True):
        result=subprocess.run(["docker","exec","-i",ACCOUNT,"psql","-XAtq","-v","ON_ERROR_STOP=1","-U","yijie_personal","-d",database,*args],
                              input=command.encode() if isinstance(command,str) else command,capture_output=True)
        if (result.returncode==0)!=want:raise RuntimeError("unexpected operator database result")
        return result.stdout.decode()
    created=False
    try:
        sql("yijie_personal_178","CREATE DATABASE "+db+" TEMPLATE template0;");created=True
        args=["docker","exec",SOURCE,"pg_dump","-Fc","-U","yijie","-d","yijie_api","--no-owner","--no-acl"]
        for table in tables:args.extend(["--table","public."+table])
        copy=subprocess.run(args,capture_output=True,check=True)
        # A source which has already retired also has operator-owned triggers.
        # Reinstall those from the canonical fence SQL below, in the new database.
        with tempfile.TemporaryDirectory() as tmp:
            archive=Path(tmp)/"accounting.dump"; archive.write_bytes(copy.stdout)
            listing=subprocess.check_output(["pg_restore","-l",archive],text=True)
            keep=[line for line in listing.splitlines() if not (
                " TRIGGER public " in line and " feat179_retired_scope " in line)]
            toc=Path(tmp)/"accounting.list";toc.write_text("\n".join(keep)+"\n")
            restore=subprocess.run(["pg_restore","--no-owner","--no-acl","-L",toc,"-f","-",archive],
                                   check=True,capture_output=True)
            sql(db,restore.stdout)
        scope=str(uuid.uuid5(uuid.NAMESPACE_OID,"yijie-local-demo/"+str(WS/"yijie-desktop/.local/demo-fast/host-home")))
        info=sql(db,"SELECT balance,revision FROM demo_credit_accounts WHERE scope=:'scope'::uuid;","-v","scope="+scope).strip().split("|")
        if len(info)!=2:raise RuntimeError("source accounting snapshot unavailable")
        params=["-v","scope="+scope,"-v","run="+run,"-v","manifest="+"1"*64,"-v","balance="+info[0],"-v","revision="+info[1]]
        fence=(ROOT/"scripts/account-source-fence.sql").read_text()
        sql(db,fence,*params);sql(db,fence,*params)
        # This is the normal legacy account opener's idempotent insert, against
        # the fenced private copy only. It must not issue a grant on reopen.
        sql(db,"INSERT INTO demo_credit_accounts SELECT * FROM demo_credit_accounts WHERE scope=:'scope'::uuid ON CONFLICT DO NOTHING;",
            "-v","scope="+scope,want=False)
        after=sql(db,"SELECT balance,revision FROM demo_credit_accounts WHERE scope=:'scope'::uuid;","-v","scope="+scope).strip().split("|")
        if after!=info or sql(db,"SELECT count(*) FROM feat179_source_retirements;").strip()!="1":raise RuntimeError("reopen changed the archived source")
    finally:
        if created:sql("yijie_personal_178","DROP DATABASE "+db+";")
    print("PASS: original ledger reconciled in isolated database, repeated retirement was idempotent, normal legacy reopen was denied, scratch database released")

if __name__=="__main__":
    try:main()
    except (RuntimeError,OSError,subprocess.SubprocessError):sys.exit("Isolated cutover recovery check incomplete")

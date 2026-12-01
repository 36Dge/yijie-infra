"""Read the original product asset scopes into a private FEAT-179 migration plan."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tomllib
from urllib.parse import quote
import uuid

ROOT=Path(__file__).resolve().parents[1]
WS=ROOT.parent
HOME=Path.home()/"Library/Application Support"
ACCOUNT=HOME/"ai.yijie.feat178/environment"
DAILY=HOME/"com.yijie.ai"
DEMO_OWNER="12500000-0000-4000-8000-000000000001"
DEMO_TENANT="12500000-0000-4000-8000-100000000001"
SCOPE=DEMO_OWNER+":"+DEMO_TENANT
def inventory_module():
    spec=importlib.util.spec_from_file_location("account_inventory",ROOT/"scripts/account-migration-inventory.py")
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def require(ok, label):
    if not ok: raise ValueError(label)

def save(path, value):
    data=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
    if path.exists():
        require(path.resolve()==path and path.read_bytes()==data,"既有盘点与当前事实不符，请建立新批次。")
    else:
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"wb") as f:f.write(data); f.flush(); os.fsync(f.fileno())
    return hashlib.sha256(data).hexdigest()

def mysql(sql):
    args=["docker","exec","-i","yijie-feat153-workflow-coze-workflow-mysql-1","sh","-c",
          'export MYSQL_PWD="$(cat /run/private/mysql-password)"; exec mysql -N -B --raw -u workflow coze_workflow_local']
    p=subprocess.run(args,input="START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY;\n"+sql+"\nROLLBACK;\n",
                     capture_output=True,text=True,timeout=45)
    require(p.returncode==0 and len(p.stdout.encode())<96<<20,"原工作流归属或读快照异常。")
    return p.stdout.splitlines()

def workflow_snapshot():
    tables=["workflow_meta","workflow_draft","workflow_snapshot","workflow_version","workflow_execution","node_execution","yijie_workflow_local_operation"]
    columns={t:[] for t in tables}
    names=",".join("'"+t+"'" for t in tables)
    for row in mysql("SELECT table_name,column_name,data_type FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name IN ("+names+") ORDER BY table_name,ordinal_position;"):
        t,column,kind=row.split("\t");require(re.fullmatch(r"[a-z][a-z0-9_]*",column) is not None,"工作流字段异常。")
        value="x.`"+column+"`"
        if kind in ("bigint","decimal"):value="CAST("+value+" AS CHAR)"
        if kind in ("binary","varbinary","blob","longblob","mediumblob","tinyblob"):value="TO_BASE64("+value+")"
        columns[t].extend(["'"+column+"'",value])
    scope="p.scope_key='"+SCOPE+"'"
    resources="""(SELECT DISTINCT m.id FROM workflow_meta m JOIN yijie_workflow_local_principal p ON m.creator_id=p.user_id AND m.space_id=p.space_id
 JOIN yijie_workflow_local_operation o ON o.scope_key=p.scope_key AND o.workflow_id=m.id AND o.kind='create' WHERE """+scope+" AND m.app_id=0)"
    joins={"workflow_meta":("x.id",""),"workflow_draft":("x.id",""),"workflow_snapshot":("x.workflow_id",""),"workflow_version":("x.workflow_id",""),
           "workflow_execution":("x.workflow_id"," JOIN yijie_workflow_local_principal p ON p.user_id=x.operator_id AND p.space_id=x.space_id AND "+scope),
           "node_execution":("e.workflow_id"," JOIN workflow_execution e ON e.id=x.execute_id JOIN yijie_workflow_local_principal p ON p.user_id=e.operator_id AND p.space_id=e.space_id AND "+scope),
           "yijie_workflow_local_operation":("x.workflow_id"," JOIN yijie_workflow_local_principal p ON p.scope_key=x.scope_key AND "+scope)}
    selects=[]
    for t in tables:
        require(columns[t],"工作流表缺失。");wid,join=joins[t]
        selects.append("SELECT JSON_OBJECT('table','"+t+"','workflow',CAST("+wid+" AS CHAR),'record',JSON_OBJECT("+",".join(columns[t])+")) FROM "+t+" x"+join+" JOIN "+resources+" originals ON originals.id="+wid)
    rows=[json.loads(row) for row in mysql("\nUNION ALL\n".join(selects)+";")]
    pg_query="""SELECT json_build_object(
    'binding',(SELECT json_build_object('owner',owner_user_id,'tenant',tenant_id,'coze_user',coze_user_id,'coze_space',coze_space_id) FROM workflow_scope_bindings WHERE scope_key='feat-153-local-v1'),
    'resources',(SELECT coalesce(json_agg(to_jsonb(r)),'[]') FROM workflow_resources r WHERE r.scope_key='feat-153-local-v1'),
    'operations',(SELECT coalesce(json_agg(to_jsonb(o)),'[]') FROM workflow_operations o WHERE o.scope_key='feat-153-local-v1'),
    'audit',(SELECT coalesce(json_agg(to_jsonb(a)),'[]') FROM workflow_audit a WHERE a.scope_key='feat-153-local-v1'));"""
    args=["docker","exec","-i","yijie-feat153-workflow-workflow-postgres-1","psql","-U","workflow","-d","yijie_workflow_local","-XAtq","-v","ON_ERROR_STOP=1"]
    p=subprocess.run(args,input="BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n"+pg_query+"\nROLLBACK;",text=True,capture_output=True,timeout=30)
    require(p.returncode==0,"原工作流 API 快照不可读。")
    pg=json.loads(p.stdout);binding=pg["binding"]
    require(binding["owner"]==DEMO_OWNER and binding["tenant"]==DEMO_TENANT,"来源工作流空间不符。")
    meta=[r for r in rows if r["table"]=="workflow_meta"]
    require({str(r["workflow_id"]) for r in pg["resources"]}=={r["workflow"] for r in meta},"工作流 API 与 Coze 的实际资源不同。")
    require(all(r["record"]["deleted_at"] and str(r["record"]["space_id"])==binding["coze_space"] for r in meta),"出现活动工作流，须核定其在线版本。")
    require(all(int(r["record"]["status"]) in (2,3,4) for r in rows if r["table"]=="workflow_execution"),"工作流仍在运行。")
    for key in ("resources","operations","audit"):pg[key].sort(key=lambda x:json.dumps(x,sort_keys=True))
    rows.sort(key=lambda x:(x["table"],x["workflow"],json.dumps(x["record"],sort_keys=True)))
    return {"api":pg,"coze":rows}

def skill_snapshot(folder, run):
    src=folder/"skill-sources.json"
    if not src.exists():
        subprocess.run(["go","run","-trimpath","./cmd/account-product-inventory",str(run)],cwd=WS/"yijie-agent-host",check=True)
    entries=json.loads(src.read_bytes())
    cfg=tomllib.loads((WS/"yijie-desktop/.local/demo-fast/codex-home/config.toml").read_text())
    states={name:record.get("enabled") for name,record in cfg.get("plugins",{}).items() if name.endswith(("@yijie-user","@yijie-builtin"))}
    require(all(type(v) is bool for v in states.values()) and set(states)<={e["plugin"] for e in entries},"原技能安装表与 Runtime 插件状态不一致。")
    selected=[dict(entry,installed=entry["plugin"] in states,enabled=states.get(entry["plugin"],False)) for entry in entries if entry["origin"]=="user" or entry["plugin"] in states]
    selected.sort(key=lambda e:e["id"])
    return selected

def expert_snapshot():
    base=WS/"yijie-desktop/.local/feat164-kimi-k31/skill-packages-experts"
    raw=(base/"bundle-manifest.json").read_bytes()
    pin=json.loads((WS/"yijie-desktop/contracts/experts-assets-feat164.candidate.json").read_bytes())
    require(hashlib.sha256(raw).hexdigest()==pin["manifest_sha256"],"专家发行目录与原版不符。")
    items={v["id"]:v for v in json.loads(raw)["skills"]}
    root=DAILY/"skills/installed"
    out=[]
    for d in root.iterdir():
        if d.name.startswith("."):continue
        require(d.resolve()==d and d.is_dir() and d.name in items,"原安装目录有未识别的资源。")
        item=items[d.name]
        receipt=json.loads((d/".yijie-install.json").read_bytes())
        require(receipt["skill_id"]==d.name and receipt["archive_sha256"]==item["archive"]["sha256"] and receipt["version"]==item["version"],"安装回执与发行目录不符。")
        if not item.get("expert"):continue
        for entry in receipt["files"]:
            f=d/entry["path"]
            require(f.resolve()==f and f.is_relative_to(d) and f.is_file() and f.stat().st_size==entry["size"]
                    and hashlib.sha256(f.read_bytes()).hexdigest()==entry["sha256"],"原专家资源无法核对。")
        out.append(dict(id=d.name,version=receipt["version"],digest=receipt["archive_sha256"],enabled=not(d/".yijie-disabled").exists()))
    return sorted(out,key=lambda row:row["id"])

def layout_preferences():
    allowed={"yijie.desktop.ui.sidebar.v1":{"collapsed","expanded"},"yijie.desktop.ui.theme.v1":{"auto","light","dark"},
             "yijie.desktop.ui.workflow-create-guide.v1":{"seen"}}
    out={}
    for f in (Path.home()/"Library/WebKit/com.yijie.ai").rglob("localstorage.sqlite3"):
        require(f.resolve()==f,"原界面偏好路径异常。")
        db=sqlite3.connect(f.as_uri()+"?mode=ro",uri=True)
        try:
            for key,value in db.execute("SELECT key,value FROM ItemTable WHERE key IN (?,?,?)",tuple(allowed)):
                value=value.decode("utf-16-le") if isinstance(value,bytes) else value
                require(value in allowed[key] and out.get(key,value)==value,"原界面偏好存在冲突。")
                out[key]=value
        finally: db.close()
    return out


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("run",type=uuid.UUID);parser.add_argument("--login-run",type=uuid.UUID,required=True);parser.add_argument("--recipient-proof",type=uuid.UUID,required=True)
    a=parser.parse_args();os.umask(0o077)
    folder=ACCOUNT/"migrations"/str(a.run)
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    st=folder.stat();require(folder.resolve()==folder and st.st_uid==os.getuid() and st.st_mode & 0o077==0,"迁移目录归属异常。")
    inv=inventory_module()
    preview=inv.preview_transfer(a.login_run,a.recipient_proof)
    real=inv.inventory()["source"]
    receiver=json.loads((ACCOUNT/"qualification"/str(a.login_run)/"account-login.json").read_bytes())
    binding={"version":1,"run":str(a.run),"login":str(a.login_run),"decision":str(a.recipient_proof),"user":str(uuid.UUID(receiver["user_id"])),"tenant":str(uuid.UUID(receiver["tenant_id"])),"source":real["source_identity_digest"],"source_facts":real["accounting_facts_digest"],"source_journal":real["posting_digest"],"preview":preview}
    skills=skill_snapshot(folder,a.run);workflows=workflow_snapshot()
    experts=expert_snapshot();preferences=layout_preferences()
    for name,record in (("skills",skills),("workflows",workflows),("experts",experts),("preferences",preferences),("binding",binding)):
        save(folder/(name+".json"),record)
    print(json.dumps({"expert_resources":len(experts),"layout_preferences":len(preferences),"skill_installed":sum(e["installed"] for e in skills),"skill_enabled":sum(e["enabled"] for e in skills),"user_skills":sum(e["origin"]=="user" for e in skills),"workflow_records":{name:sum(r["table"]==name for r in workflows["coze"]) for name in ("workflow_meta","workflow_version","workflow_execution","node_execution")},"published":False}))

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,OSError,subprocess.SubprocessError) as e:sys.exit(str(e) if isinstance(e,ValueError) and not isinstance(e,json.JSONDecodeError) else "私有资产快照未完成。")

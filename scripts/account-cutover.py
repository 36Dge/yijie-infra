"""Coordinate the authorized daily-to-personal transition on this installation."""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit
import uuid

HERE=Path(__file__).resolve().parent
INFRA=HERE.parent
WS=INFRA.parent
STATE=Path.home()/"Library/Application Support/ai.yijie.feat178/environment"
ACTIVE=STATE/"active-account-cutover.json"
FILES=("binding.json","experts.json","native-assets.json","preferences.json","skills.json","workflows.json")

def module(name, filename):
    spec=importlib.util.spec_from_file_location(name,HERE/filename)
    selected=importlib.util.module_from_spec(spec);spec.loader.exec_module(selected)
    return selected
infra=module("cutover_infra","personal-local.py")
inv=module("cutover_inventory","account-migration-inventory.py")

def require(test,reason):
    if not test: raise ValueError(reason)

def write_once(path,value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        if path.exists():
            require(inv.private_json(path, max(8192,len(data))) == value, "已有切换记录与本批不同。")
            os.fsync(directory)
            return
        stage = path.parent / (".transition-" + secrets.token_hex(12))
        try:
            with stage.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.rename(stage, path)
            os.fsync(directory)
        finally:
            stage.unlink(missing_ok=True)
    finally:
        os.close(directory)


def package(run):
    folder=STATE/"migrations"/str(run)
    require(folder.resolve()==folder and folder.stat().st_mode&0o077==0,"迁移目录需要核对。")
    hashes={};combined=hashlib.sha256()
    for name in FILES:
        f=folder/name
        st=f.lstat()
        require(f.is_file() and f.resolve()==f and st.st_nlink==1 and st.st_uid==os.getuid() and st.st_mode&0o077==0 and st.st_size<=96<<20,"迁移材料需要核对。")
        hashes[name]=hashlib.sha256(f.read_bytes()).hexdigest()
        combined.update((name+"\0"+hashes[name]+"\n").encode())
    b=json.loads((folder/"binding.json").read_bytes())
    require(b["run"]==str(run),"移交批次不匹配。")
    stamp={"run":str(run),"user":b["user"],"tenant":b["tenant"],"manifest":combined.hexdigest(),"files":hashes}
    return folder,b,stamp

def wallet_fence(run,stamp,source):
    path=INFRA/"environments/local/generated/builtin-web/postgres-dsn"
    require(path.resolve()==path and path.stat().st_uid==os.getuid() and path.stat().st_mode&0o077==0,"日常账本凭据不符。")
    u=urlsplit(path.read_text().strip())
    require((u.scheme,u.hostname,u.port,u.username,u.path,u.query)==("postgres","127.0.0.1",5432,"yijie","/yijie_api","sslmode=disable"),"原账数据库不符。")
    scope=uuid.uuid5(uuid.NAMESPACE_OID,"yijie-local-demo/"+str(WS/"yijie-desktop/.local/demo-fast/host-home"))
    sql=(HERE/"account-source-fence.sql").read_text()
    args=["psql","-X","-qAtw","-v","ON_ERROR_STOP=1","-U","yijie","-h","127.0.0.1","-p","5432","-d","yijie_api",
          "-v","scope="+str(scope),"-v","run="+str(run),"-v","manifest="+stamp["manifest"],"-v","balance="+str(source["source_balance_hundredths"]),
          "-v","revision="+str(source["source_revision"])]
    r=subprocess.run(args,input=sql,text=True,capture_output=True,env={"PATH":os.environ["PATH"],"PGPASSWORD":unquote(u.password),"PGCONNECT_TIMEOUT":"4"})
    require(r.returncode==0,"日常账本水位或停写记录不符。")

def preserve(run,folder):
    desktop=WS/"yijie-desktop/.local/demo-fast"
    original=Path.home()/"Library/Application Support/com.yijie.ai"
    # Only known original data roots are relocated, on their own filesystem.
    # Never replace an existing archive or merge two copies on a retry.
    for root,names in [(desktop,("host-home","codex-home")),(original,("demo-fast-v1","skill-market","skills"))]:
        archive=root/".account-archive"/str(run)
        archive.mkdir(mode=0o700,parents=True,exist_ok=True)
        require(archive.resolve()==archive and archive.stat().st_mode&0o077==0,"原数据归档目录不符。")
        for name in names:
            src=root/name;dest=archive/name
            if dest.exists():
                require(not src.exists() and dest.is_dir() and dest.resolve()==dest,"原路径与归档同时存在。")
                continue
            require(src.is_dir() and src.resolve()==src and src.stat().st_uid==os.getuid(),"原数据目录需要核对。")
            src.rename(dest)
    keys=STATE/"providers";keys.mkdir(mode=0o700,exist_ok=True)
    for name in ("minimax-api-key","kimi-api-key"):
        src=WS/"yijie-agent-host/.local/secrets"/name;dest=keys/name
        if dest.exists():
            require(dest.resolve()==dest and dest.is_file() and dest.stat().st_mode & 0o077==0,"账号模型凭据来源异常。")
            if src.exists():
                require(src.resolve()==src and src.is_file() and src.read_bytes()==dest.read_bytes(),"模型凭据无法核对。")
                archived=src.parent/".account-archive"/str(run);archived.mkdir(mode=0o700,parents=True,exist_ok=True)
                require(not (archived/name).exists(),"模型凭据归档冲突。");src.rename(archived/name)
            continue
        if name=="kimi-api-key" and not src.exists():continue
        require(src.resolve()==src and src.is_file() and src.stat().st_mode&0o077==0,"模型服务凭据不符。")
        src.rename(dest)
    old_private=INFRA/"environments/local/generated/feat-153/private"
    workflow_archive=old_private/".account-archive"/str(run);workflow_archive.mkdir(mode=0o700,parents=True,exist_ok=True)
    for name in ("k-ac.json","k-na.json"):
        src=old_private/name;dst=workflow_archive/name
        if dst.exists():require(not src.exists() and dst.resolve()==dst,"工作流凭据归档冲突。")
        else:
            require(src.is_file() and src.resolve()==src and src.stat().st_mode&0o077==0,"工作流凭据不符。")
            src.rename(dst)
    write_once(folder/"source-retired.json",{"run":str(run),"retired":True})

def source_seals(archived=None, *, resuming=False):
    def source_dir(root,name):
        original=root/name
        if archived is None:
            return original
        saved=root/".account-archive"/str(archived)/name
        if resuming and not saved.exists():
            return original
        if resuming:
            require(not original.exists(),"原始目录与封存目录同时存在。")
        return saved
    base=WS/"yijie-desktop/.local/demo-fast"
    host=source_dir(base,"host-home")
    runtime=source_dir(base,"codex-home")
    native=source_dir(Path.home()/"Library/Application Support/com.yijie.ai","demo-fast-v1")/"chat/conversations.db"
    files={"native":native,"native_wal":native.with_name(native.name+"-wal"),"host":host/"sessions.db",
           "fee_queue":host/"turn-credit-delivery.db","skills":host/"skill-market-v2/state.db","runtime_config":runtime/"config.toml"}
    result={}
    for name,f in files.items():
        if name=="native_wal" and not f.exists():result[name]=None;continue
        require(f.resolve()==f and f.is_file(),"待封存的来源文件不可核对。")
        with f.open("rb") as stream:result[name]=hashlib.file_digest(stream,"sha256").hexdigest()
    return result

def maintenance_session(folder,stamp,offline=False,recovering=False):
    rows={}
    for line in subprocess.check_output(["ps","-axo","pid=,ppid=,comm="],text=True).splitlines():
        parts=line.strip().split(None,2)
        if len(parts)==3:rows[int(parts[0])]=(int(parts[1]),parts[2])
    managed={pid for pid,(_,p) in rows.items() if str(WS)+"/" in p and Path(p).name in ("yijie-desktop","desktop-host","yijie-agent-host","yijie-mcp-worker")}
    if not managed and offline:return None
    proof=json.loads((folder/"signed-preview-ui.json").read_bytes())
    require(proof.get("maintenance") is True and proof["user"]==stamp["user"] and proof["tenant"]==stamp["tenant"] and proof["run"]==stamp["run"] and not(folder/"deferred.json").exists(),"本批签名账号端尚未进入交接确认页面。")
    clients=[pid for pid in managed if Path(rows[pid][1]).name=="yijie-desktop"]
    require(len(clients)==1,"另有客户端或 Host 正在使用原资料。")
    pid=clients[0]
    require(recovering or pid==proof["pid"],"等待确认的账号客户端已退出。")
    exe=Path(rows[pid][1]);bundle=exe.parents[2]
    require(exe.resolve()==exe and exe==bundle/"Contents/MacOS/yijie-desktop" and bundle.name=="易界 AI.app" and bundle.parent.parent==WS/"yijie-desktop/.local/feat179/signed"
            and re.fullmatch(r"[a-f0-9]{64}",bundle.parent.name),"当前窗口不是签名账号制品。")
    subprocess.run(["codesign","--verify","--strict","-R",'=identifier "ai.yijie.feat178.desktop" and anchor apple generic',str(bundle)],check=True)
    for child in managed:
        ancestor=child
        while ancestor in rows and ancestor!=pid and ancestor>1:ancestor=rows[ancestor][0]
        require(ancestor==pid,"另有客户端或 Host 正在使用原资料。")
    return "preview" if pid == proof["pid"] else "account"

def clean_source_services():
    alive=subprocess.check_output(["docker","ps","--filter","label=com.docker.compose.project=yijie-feat153-workflow","--format","{{.Names}}"],text=True)
    require(not alive.strip(),"原工作流服务尚未正常退出。")

def verify_publication(run,folder,stamp,preview,*,resume=False):
    native=inv.private_json(folder/"native-ready.json",1<<20)
    require(native["manifest"]==stamp["manifest"] and native["run"]==str(run) and
            (native["user"],native["tenant"])==(stamp["user"],stamp["tenant"]),"原生与账本回执不一致。")
    require(json.loads((folder/"source-seals.json").read_bytes())==source_seals(run),"封存文件与原水位不符。")
    db=inv.snapshot(STATE/"api-dsn","yijie_personal",19432,"yijie_personal_178","""
       SELECT json_build_object('recorded',c.component_receipt=:'native'::jsonb,'opening',i.target_before,
         'net',i.source_net,'revision',i.published_revision,'transfer',p.delta,'sum_at_publication',
         (SELECT sum(delta) FROM demo_credit_postings WHERE scope=i.target_scope AND revision<=i.published_revision),
         'source_rows',(SELECT count(*) FROM demo_credit_postings WHERE scope=i.archive_scope),
         'source_sum',(SELECT sum(delta) FROM demo_credit_postings WHERE scope=i.archive_scope),
         'other_imports',(SELECT count(*) FROM personal_credit_imports WHERE source_key=i.source_key AND user_id<>i.user_id),
         'transfers',(SELECT count(*) FROM demo_credit_postings WHERE scope=i.target_scope AND posting_key LIKE 'demo_import/%'),
         'signup',(SELECT count(*) FROM demo_credit_postings WHERE scope=i.target_scope AND posting_key='signup_award'),
         'other_accounts',(SELECT count(*) FROM personal_workspaces w WHERE w.user_id<>i.user_id))
       FROM personal_daily_cutovers c JOIN personal_credit_imports i USING(source_scope,source_key,user_id,tenant_id)
       JOIN demo_credit_postings p ON (p.scope,p.revision)=(i.target_scope,i.published_revision)
       WHERE c.run=:'run'::uuid AND c.manifest=:'manifest' AND c.stage='published';""",
       dict(run=run,manifest=stamp["manifest"],native=json.dumps(native,separators=(",",":"))))
    require(db["recorded"] and db["net"] == db["transfer"] == db["source_sum"] == preview["source_balance_hundredths"]
            and db["sum_at_publication"] == db["opening"] + db["net"] and db["source_rows"] == preview["source_revision"]
            and db["transfers"] == db["signup"] == 1 and db["other_imports"] == 0, "真实账本未通过独立对账。")
    receipt = {"run": str(run), "manifest": stamp["manifest"], "before": db["opening"],
               "delta": db["net"], "after": db["sum_at_publication"], "revision": db["revision"]}
    if resume:
        write_once(folder/"published.json", receipt)
    require(inv.private_json(folder/"published.json") == receipt, "本机发布回执与实际入账不一致。")
    print(json.dumps(dict(verified=True,publication_balance=receipt["after"],source_rows=db["source_rows"],
                          other_accounts=db["other_accounts"],other_imports=0,skills=native["skills"],
                          enabled=native["enabled"],expert_versions=native["experts"],connectors=len(native["connectors"]))))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["review","seal","stage","defer","verify"]);parser.add_argument("run",type=uuid.UUID)
    parser.add_argument("--owner-approved",action="store_true")
    a=parser.parse_args();os.umask(0o077)
    if a.action in ("stage", "seal", "defer"):
        with (STATE/"cutover.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            execute(a)
    else:
        execute(a)


def execute(a):
    folder,b,stamp=package(a.run)
    approval=folder/"owner-approval.json"
    approved=None
    if approval.exists():
        require(inv.private_json(approval)==stamp, "已批准的迁移清单发生变化。")
        approved=(b,stamp)
    preview=inv.preview_transfer(uuid.UUID(b["login"]),uuid.UUID(b["decision"]),approved)
    skills=json.loads((folder/"skills.json").read_bytes());experts=json.loads((folder/"experts.json").read_bytes())
    native=json.loads((folder/"native-assets.json").read_bytes());work=json.loads((folder/"workflows.json").read_bytes())
    require((preview["source_revision"],preview["source_balance_hundredths"])==(b["preview"]["source_revision"],b["preview"]["source_balance_hundredths"]),"原账水位与预演不符。")
    if a.action=="verify":
        require(approved and preview["already_published"] and json.loads(ACTIVE.read_bytes())=={"run":str(a.run),"manifest":stamp["manifest"]},
                "需要匹配的原授权与已公布批次。")
        verify_publication(a.run,folder,stamp,preview)
        return
    if a.action=="defer":
        require(not (folder/"owner-approval.json").exists() and not ACTIVE.exists(),"本批实际切换已授权，请使用原批恢复。")
        write_once(folder/"deferred.json",{"run":str(a.run)}); print("已保留真实账号的正常使用。");return
    if a.action=="seal":
        clean_source_services()
        require(not maintenance_session(folder,stamp,offline=True),"应在正常退出后核定原始文件。")
        write_once(folder/"source-seals.json",source_seals())
        print("已核定原生库、Host、原账队列与技能来源文件的水位。");return
    if a.action=="review":
        print(json.dumps(dict(preview=preview,installed_skills=sum(x["installed"] for x in skills),expert_versions=len(experts),
                              connectors=len(native["connectors"]),needs_reauthorization=sum(x["requires_reauthorization"] and x["service"]!="kimi-web" for x in native["connectors"]),
                              original_workflows=len(work["api"]["resources"]),active_user_projects=native["counts"]["user_project_active"],manifest=stamp["manifest"])))
        return
    require(a.owner_approved,"真实切换需要负责人针对本批的明确授权。")
    if preview["already_published"] or (folder/"published.json").exists():
        require(approved and preview["already_published"] and inv.private_json(folder/"owner-approval.json") == stamp
                and json.loads(ACTIVE.read_bytes()) == {"run":str(a.run),"manifest":stamp["manifest"]},
                "现有批次与原授权不符。")
        verify_publication(a.run,folder,stamp,preview,resume=True)
        return
    clean_source_services()
    client=maintenance_session(folder,stamp,offline=bool(approved),recovering=bool(approved))
    seals=source_seals(a.run, resuming=True) if approved else source_seals()
    require(inv.private_json(folder/"source-seals.json")==seals, "原数据在预演后发生变化。")
    require(not ACTIVE.exists() or json.loads(ACTIVE.read_bytes())=={"run":str(a.run),"manifest":stamp["manifest"]},"已有其他批次。")
    write_once(folder/"owner-approval.json",stamp)
    write_once(ACTIVE,{"run":str(a.run),"manifest":stamp["manifest"]})
    wallet_fence(a.run,stamp,preview)
    api,_=infra.build_account_candidate()
    infra.db(api)
    subprocess.run([api,"stage-cutover",str(a.run)],env=infra.env(),cwd=WS/"yijie-api",check=True)
    preserve(a.run,folder)
    print("原来源已封存，等待受让人的原生回执。",flush=True)
    if client == "preview" or (folder/"native-ready.json").is_file():
        subprocess.run([api,"publish-cutover",str(a.run)],env=infra.env(),cwd=WS/"yijie-api",check=True)
        verify_publication(a.run,folder,stamp,preview)
        print("已公布本批积分与业务资料。")


if __name__=="__main__":
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError,inv.InventoryError) as e:
        sys.exit(str(e) if isinstance(e,(ValueError,inv.InventoryError)) else "切换未完成，原记录已保留，请核对当前检查点。")

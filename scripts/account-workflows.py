"""Provision and run the private personal workflow engine on this development Mac."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
COZE = ROOT.parent / "yijie-coze"
HOME_DIR = Path.home() / "Library/Application Support/ai.yijie.feat178/environment"
STATE = HOME_DIR / "workflows"
IMAGES = json.loads((ROOT/"config/workflow-local/images.lock.json").read_text())["images"]
PROJECT = "yijie-feat179-workflows"


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if path.resolve() != path or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("账号工作流目录保护状态异常。")


def save(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(data.encode())
            f.flush()
            os.fsync(f.fileno())
            if path.exists(): raise ValueError("工作流配置已存在。")
            os.link(f.name, path)
        finally:
            os.unlink(f.name)


def setup():
    private_dir(STATE)
    private = STATE / "private"
    if private.exists():
        expected = ["k-ac.json","mysql-root-password","mysql-password","mysql-dsn","redis.conf","redis-password","minio-access","minio-secret"]
        for name in expected:
            p = private/name
            st = p.lstat()
            if p.resolve() != p or not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
                raise ValueError("账号工作流既有凭据需要恢复。")
    else:
        # Never rotate credential material behind an existing data volume.
        volumes=subprocess.check_output(["docker","volume","ls","--filter","label=com.docker.compose.project="+PROJECT,"--format","{{.Name}}"],text=True)
        if volumes.strip(): raise ValueError("现有工作流数据卷缺少原有凭据。")
        with tempfile.TemporaryDirectory(dir=STATE) as tmp:
            staging=Path(tmp)/"private"
            private_dir(staging)
            mysql,redis=secrets.token_hex(24),secrets.token_hex(24)
            values={"mysql-password":mysql,"mysql-root-password":secrets.token_hex(32),
                    "mysql-dsn":f"workflow:{mysql}@tcp(coze-workflow-mysql:3306)/coze_workflow_local?charset=utf8mb4&parseTime=true",
                    "redis-password":redis,"redis.conf":"bind 0.0.0.0\nport 6379\nprotected-mode yes\nappendonly yes\nappendfsync everysec\ndir /data\nrequirepass "+redis+"\n",
                    "minio-access":"yijie"+secrets.token_hex(8),"minio-secret":secrets.token_hex(28),
                    "k-ac.json":json.dumps(dict(schema_version=1,run_epoch=str(uuid.uuid4()),token=secrets.token_hex(32)))}
            for name,content in values.items(): save(staging/name,content)
            staging.rename(private)
    return json.loads((private/"k-ac.json").read_text())["run_epoch"]


def source_tag():
    digest=hashlib.sha256()
    for f in sorted(f for f in (COZE/"backend").rglob("*") if f.is_file() and not f.is_symlink() and f.suffix in (".go",".sql",".mod",".sum")):
        digest.update(str(f.relative_to(COZE)).encode()+b"\0"+hashlib.sha256(f.read_bytes()).digest())
    digest.update((COZE/"docker/workflow-local/Dockerfile").read_bytes())
    return "yijie-local/feat179-workflow:"+digest.hexdigest()[:20]


def compose(epoch, image, *arguments):
    environment = {**os.environ, "WORKFLOW_EPOCH": str(uuid.UUID(epoch)), "WORKFLOW_GENERATED": str(STATE),
                   "WORKFLOW_PRIVATE": str(STATE/"private"), "WORKFLOW_UID": str(os.getuid()),
                   "WORKFLOW_GID": str(os.getgid()), "COZE_IMAGE": image}
    environment.update({name.upper()+"_IMAGE": IMAGES[name]["reference"] for name in ("mysql","redis","minio","postgres")})
    subprocess.run(["docker", "compose", "-p", PROJECT, "-f", str(ROOT/"compose/workflow-account.yml"), *arguments],
                   env=environment, check=True)


def stop():
    if (STATE/"epoch").is_file():
        compose((STATE/"epoch").read_text(), source_tag(), "stop", "-t", "-1")


def ensure():
    epoch=setup()
    epoch_file=STATE/"epoch"
    if not epoch_file.exists():save(epoch_file,epoch)
    if epoch_file.read_text()!=epoch:raise ValueError("工作流实例与安装不符。")
    image=source_tag()
    if subprocess.run(["docker","image","inspect",image],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode:
        subprocess.run(["docker","build","--build-arg","GO_IMAGE="+IMAGES["go"]["reference"],"--label","ai.yijie.feature=FEAT-179",
                        "-t",image,"-f","docker/workflow-local/Dockerfile","."],cwd=COZE,check=True)
    schema=STATE/"upstream-schema.sql"
    if not schema.exists():
        subprocess.run([sys.executable,"-B",str(COZE/"scripts/yijie/prepare-workflow-schema.py"),"--output",str(schema)],check=True)
    def run(*args): compose(epoch,image,*args)
    run("up","-d","--wait","coze-workflow-mysql","coze-workflow-redis","coze-workflow-minio")
    stamp=STATE/"mysql-version-1"
    if not stamp.exists():
        run("run","--rm","--no-deps","coze-workflow","-migrate-local")
        save(stamp,epoch)
    elif stamp.read_text()!=epoch:
        raise ValueError("工作流数据库初始化记录来自其他安装。")
    run("up","-d","--wait","coze-workflow")
    print("个人工作流数据库和 Coze 已就绪。",flush=True)


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stop", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    private_dir(STATE)
    try:
        with (STATE/"controller.lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            if args.stop:
                stop()
            else:
                ensure()
    except (ValueError, OSError, subprocess.CalledProcessError):
        sys.exit("账号工作流启动未完成，请核对受管数据库与服务状态。")

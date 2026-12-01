#!/usr/bin/env python3
"""Control only FEAT-178's persistent local validation stack."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.request import urlopen
import uuid

ROOT = Path(__file__).resolve().parents[1]
API = ROOT.parent / "yijie-api"
STATE = Path.home() / "Library/Application Support/ai.yijie.feat178/environment"
BUILD = API / ".local/feat178/bin"
VOLUMES = ("yijie-feat178-accounts-pg","yijie-feat178-identity-pg")
ISSUER = "https://localhost:18443/realms/yijie-178"
PROJECT = "yijie-feat178-accounts"

class LocalError(Exception):
    pass

def env():
    # Do not forward provider credentials, cloud profiles, developer debug flags
    # or application-specific Homes to the app, SMS operator or local services.
    keep={"PATH","HOME","USER","LOGNAME","SHELL","LANG","TMPDIR","__CF_USER_TEXT_ENCODING","XDG_RUNTIME_DIR","PNPM_HOME"}
    result = {k: v for k,v in os.environ.items() if k in keep or k.startswith("LC_")}
    result.update(YIJIE_ENV="local",YIJIE_LOGIN_PROFILE="phone_sms",YIJIE_PERSONAL_HOME=str(STATE))
    return result

def call(args, **opts):
    opts.setdefault("env",env())
    return subprocess.run([str(a) for a in args],check=True,**opts)

def quiet(args, **opts):
    return call(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**opts)

def output(args):
    return call(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True).stdout.strip()

def compose(*args):
    call(["docker","compose","-p",PROJECT,"-f",ROOT/"compose/personal-local.yml",*args],env=env())

def plain(path, content):
    with path.open("x") as file:
        file.write(content)

def cert(root, name, subject, extensions):
    quiet(["openssl","req","-new","-newkey","rsa:3072","-nodes","-subj","/CN="+subject,
           "-keyout",root/(name+".key"),"-out",root/(name+".csr")])
    plain(root/(name+".ext"),extensions+"\n")
    quiet(["openssl","x509","-req","-in",root/(name+".csr"),"-CA",root/"ca.pem","-CAkey",root/"ca.key",
           "-set_serial","0x"+secrets.token_hex(15),"-days","365","-sha256","-extfile",root/(name+".ext"),"-out",root/(name+".pem")])
    (root/(name+".csr")).unlink()
    (root/(name+".ext")).unlink()

def new_state(path):
    for name in ("idp","edge"):
        (path/name).mkdir(mode=0o700)
    installation=str(uuid.uuid4())
    password=secrets.token_hex(32)
    plain(path/"account-password",password)
    plain(path/"identity-password",secrets.token_hex(32))
    plain(path/"api-dsn","postgres://yijie_personal:"+password+"@127.0.0.1:19432/yijie_personal_178?sslmode=disable")
    quiet(["openssl","req","-x509","-newkey","rsa:3072","-nodes","-days","730","-sha256","-subj","/CN=Yijie FEAT-178 "+installation,
           "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign",
           "-keyout",path/"ca.key","-out",path/"ca.pem"])
    cert(path,"server","localhost","basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1")
    # Separate frontend and product server private keys.
    cert(path,"edge-server","localhost","basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost")
    for ext in ("pem","key"):
        (path/("edge-server."+ext)).rename(path/"edge"/("server."+ext))
    cert(path,"idp-client","personal-idp","basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://yijie.local/feat-178/idp")
    idp=path/"idp"
    plain(idp/"idp-store-password",secrets.token_hex(32))
    quiet(["openssl","pkcs12","-export","-in",path/"idp-client.pem","-inkey",path/"idp-client.key","-certfile",path/"ca.pem",
           "-passout","file:"+str(idp/"idp-store-password"),"-out",idp/"idp-client.p12"])
    (path/"idp-client.key").unlink()
    (path/"idp-client.pem").unlink()
    shutil.copyfile(path/"ca.pem",idp/"ca.pem")
    digest=hashlib.sha256((path/"ca.pem").read_bytes()).hexdigest()
    plain(path/"ca.sha256",digest)
    plain(path/"installation.json",json.dumps(dict(id=installation,issuer=ISSUER,ca_sha256=digest,client="yijie-personal-desktop",api="https://localhost:19443"))+"\n")

def volumes():
    endpoint=output(["docker","context","inspect","--format","{{.Endpoints.docker.Host}}"])
    if not endpoint.startswith("unix://"):
        raise LocalError("本地验证仅使用本机 Docker socket。")
    return set(output(["docker","volume","ls","--format","{{.Name}}"]).splitlines())

def installation_id():
    if not STATE.is_dir() or STATE.is_symlink() or STATE.stat().st_uid!=os.getuid() or STATE.stat().st_mode&0o077:
        raise LocalError("账号环境目录无法安全使用。")
    data=json.loads((STATE/"installation.json").read_text())
    digest=hashlib.sha256((STATE/"ca.pem").read_bytes()).hexdigest()
    if data["issuer"]!=ISSUER or data["client"]!="yijie-personal-desktop" or data["api"]!="https://localhost:19443" or digest!=data["ca_sha256"] or digest!=(STATE/"ca.sha256").read_text():
        raise LocalError("已保存的身份服务或证书不匹配，请恢复原环境。")
    return str(uuid.UUID(data["id"]))

def prepare():
    os.umask(0o077)
    STATE.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with (STATE.parent/"setup.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        existing=volumes()
        if not STATE.exists():
            if existing.intersection(VOLUMES):
                raise LocalError("发现已有账号数据卷。请恢复原安装配置，不能重新开户。")
            with tempfile.TemporaryDirectory(dir=STATE.parent,prefix="prepare-") as temp:
                stage=Path(temp)/"environment"; stage.mkdir(mode=0o700)
                new_state(stage);stage.rename(STATE)
        ident=installation_id()
        for name in VOLUMES:
            if name not in existing:
                if (STATE/"volumes-ready").exists():
                    raise LocalError("已绑定的持久卷缺失。已停止，未创建替代卷。")
                quiet(["docker","volume","create","--label","ai.yijie.feat178.installation="+ident,name])
            if output(["docker","volume","inspect","--format",'{{index .Labels "ai.yijie.feat178.installation"}}',name])!=ident:
                raise LocalError("持久卷归属与安装记录不符。")
        if not (STATE/"volumes-ready").exists():
            plain(STATE/"volumes-ready",ident)

def build():
    BUILD.mkdir(mode=0o700,parents=True,exist_ok=True)
    call(["go","build","-trimpath","-o",BUILD/"personal-local","./cmd/personal-local"],cwd=API)
    # The login Keychain grants access to the operator executable. An unrelated
    # repository commit should not change that executable's identity.
    with (BUILD/"sms-build.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        target=BUILD/"personal-sms"
        receipt=BUILD/"personal-sms.build.json"
        def digest(path):
            with path.open("rb") as stream:
                return hashlib.file_digest(stream,"sha256").hexdigest()
        with tempfile.TemporaryDirectory(dir=BUILD) as scratch:
            candidate=Path(scratch)/"personal-sms"
            call(["go","build","-trimpath","-buildvcs=false","-o",candidate,"./cmd/personal-sms"],cwd=API)
            expected=digest(candidate)
            installed=digest(target) if target.is_file() else None
            saved=json.loads(receipt.read_text()) if receipt.is_file() else {}
            if installed==expected or (installed and saved=={"source_build":expected,"installed":installed}):
                return
            adopt=False
            if installed and not saved:
                # Adopt a byte-identical, previously authorized canonical build.
                old=Path(scratch)/"previous"
                call(["go","build","-trimpath","-o",old,"./cmd/personal-sms"],cwd=API)
                adopt=digest(old)==installed
            if not adopt:
                os.replace(candidate,target)
                installed=expected
            pending=Path(scratch)/"receipt.json"
            pending.write_text(json.dumps({"source_build":expected,"installed":installed})+"\n")
            os.replace(pending,receipt)

def build_account_candidate():
    """Build immutable local candidates without replacing previously authorized executables."""
    root = API / ".local/feat179/services"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    binaries = []
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        for name in ("personal-local", "personal-sms"):
            built = Path(scratch) / name
            call(["go", "build", "-trimpath", "-buildvcs=false", "-o", built, "./cmd/" + name], cwd=API)
            with built.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            dest = root / digest / name
            dest.parent.mkdir(mode=0o700, exist_ok=True)
            try:
                os.link(built, dest)
            except FileExistsError:
                if dest.resolve(strict=True) != dest or not dest.is_file():
                    raise LocalError("账号候选制品路径异常。")
                with dest.open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                        raise LocalError("账号候选制品需要核对。")
            binaries.append(dest)
    return tuple(binaries)

def check_database_identity(service, dbuser, database):
    """Bind both databases to this installation before any new identity is issued."""
    stamp=STATE/(service+"-bound")
    installation=str(uuid.UUID(json.loads((STATE/"installation.json").read_text())["id"]))
    command=["docker","compose","-p",PROJECT,"-f",ROOT/"compose/personal-local.yml","exec","-T",service,
             "psql","-X","-v","ON_ERROR_STOP=1","-U",dbuser,"-d",database,"-Atq"]
    def sql(query):
        return call(command,input=query+"\n",text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env()).stdout.strip()
    has_marker=sql("SELECT to_regclass('yijie_local.installation') IS NOT NULL")=="t"
    if not has_marker:
        if stamp.exists():
            raise LocalError("数据库恢复不完整。请恢复 FEAT-178 原数据卷与安装标识。")
        # An existing issued phone mapping or signup is never adopted into a new
        # identity deployment, even if the local bootstrap receipt is missing.
        if service=="account-db" and sql("SELECT to_regclass('personal_workspaces') IS NOT NULL")=="t":
            if sql("SELECT EXISTS(SELECT 1 FROM personal_workspaces) OR EXISTS(SELECT 1 FROM personal_phone_subjects)")=="t":
                raise LocalError("既有账号库缺少安装归属。请恢复原绑定。")
        if service=="identity-db" and sql("SELECT to_regclass('user_entity') IS NOT NULL")=="t":
            if sql("SELECT EXISTS(SELECT 1 FROM user_entity WHERE realm_id='yijie-178' AND username LIKE 'phone-%')")=="t":
                raise LocalError("既有身份库缺少安装归属。请恢复原绑定。")
        sql("BEGIN; CREATE SCHEMA yijie_local; CREATE TABLE yijie_local.installation(id uuid PRIMARY KEY); "
            +"INSERT INTO yijie_local.installation VALUES('"+installation+"'); COMMIT;")
    if sql("SELECT id::text FROM yijie_local.installation")!=installation:
        raise LocalError("数据库安装标识不符，请恢复原环境。")
    if stamp.exists():
        if stamp.read_text()!=installation:raise LocalError("本机安装标识不符。")
    else:plain(stamp,installation)

def db(binary=None):
    compose("up","-d","--wait","account-db")
    check_database_identity("account-db","yijie_personal","yijie_personal_178")
    call([binary or BUILD/"personal-local","migrate"],env=env())

def wait_url(url):
    context=ssl.create_default_context(cafile=str(STATE/"ca.pem"))
    until=time.monotonic()+110
    while time.monotonic()<until:
        try:
            with urlopen(url,context=context,timeout=3) as response:
                if 200<=response.status<300: return
        except (URLError,OSError):
            pass
        time.sleep(1)
    raise LocalError("独立本地服务未就绪："+url)

def idp():
    compose("up","-d","--wait","identity-db")
    check_database_identity("identity-db","keycloak","keycloak")
    compose("up","-d","--build","identity","edge")
    wait_url(ISSUER+"/.well-known/openid-configuration")

def trust_browser():
    if not STATE.exists():
        prepare()
    installation_id()
    ca = STATE / "ca.pem"
    leaf = STATE / "edge/server.pem"
    quiet(["openssl", "verify", "-trusted", ca, "-purpose", "sslserver", "-verify_hostname", "localhost", leaf])
    extensions = {"basicConstraints": "CA:FALSE", "subjectAltName": "DNS:localhost",
                  "extendedKeyUsage": "TLS Web Server Authentication"}
    for key, value in extensions.items():
        lines = output(["openssl", "x509", "-in", leaf, "-noout", "-ext", key]).splitlines()
        if len(lines) != 2 or lines[1].strip() != value or (key == "basicConstraints" and "critical" not in lines[0]):
            raise LocalError("浏览器证书必须是专属 CA 签发、仅用于 localhost 的 TLS 终端证书。")

    # macOS indexes user trust settings by the SHA-1 of the public certificate.
    # Check first so repeating setup does not request another authorization.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "trust.plist"
        exported = subprocess.run(["security", "trust-settings-export", str(path)], env=env(), capture_output=True)
        trusted = plistlib.loads(path.read_bytes()).get("trustList", {}) if exported.returncode == 0 else {}
    keychain = Path.home() / "Library/Keychains/login.keychain-db"
    # Chromium skips macOS rules with a policy string. Give it only the
    # server leaf, limited to the SSL policy and signature use (not CA use).
    for cert, result, args, constraints in (
        (ca, "trustRoot", ["-s", "localhost"], {"kSecTrustSettingsPolicyString": "localhost"}),
        (leaf, "trustAsRoot", ["-u", "1"], {"kSecTrustSettingsKeyUsage": 1, "kSecTrustSettingsResult": 2}),
    ):
        fingerprint = hashlib.sha1(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest().upper()
        rules = trusted.get(fingerprint, {}).get("trustSettings", [])
        expected = {"kSecTrustSettingsPolicyName": "sslServer", **constraints}
        if any({k:v for k,v in rule.items() if k != "kSecTrustSettingsPolicy"} == expected for rule in rules):
            continue
        call(["security", "add-trusted-cert", "-r", result, "-p", "ssl", *args, "-k", keychain, cert])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["prepare","build","up-db","up-idp","status","stop","probe","configure","trust"])
    args=p.parse_args()
    os.umask(0o077)
    if args.action=="build":build();return
    if args.action=="configure":
        desktop=ROOT.parent/"yijie-desktop"
        call([sys.executable,"-B",desktop/"scripts/login-local.py","--configure"],cwd=desktop)
        return
    if args.action=="probe":
        build()
        call([BUILD/"personal-sms","probe"],env=env());return
    if args.action=="stop":
        if not STATE.exists():raise LocalError("本机没有此账号环境。")
        compose("stop","-t","-1");return
    if args.action=="status":
        if not STATE.exists():raise LocalError("尚未准备本地账号环境。")
        compose("ps");return
    if args.action=="trust":
        trust_browser()
        print("FEAT-178 localhost 信任配置完成")
        return
    prepare()
    if args.action=="up-db":
        build();db()
    if args.action=="up-idp":idp()
    print("FEAT-178 "+args.action+" 完成")

if __name__=="__main__":
    try:main()
    except (LocalError,OSError,ValueError,KeyError,subprocess.CalledProcessError) as e:
        if isinstance(e,LocalError):print(str(e),file=sys.stderr)
        else:print("FEAT-178 前置步骤未完成，请检查上述命令状态。",file=sys.stderr)
        sys.exit(1)

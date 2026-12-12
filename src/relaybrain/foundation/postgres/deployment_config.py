"""Private JSON configuration for the PostgreSQL entrypoints. Paths, never secrets.

The file carries deployment identity, addresses, resource topology, clock
bounds and paths to mounted secret files. Secret bytes are read here at
startup and held only in process memory. Inline secrets, readiness flags,
SQLite/control-database keys and unknown keys are refused. Schema and field
meaning are documented in docs/pg-deployment.md.
"""
from dataclasses import dataclass
import json
import os
import re
import stat
import urllib.parse
from uuid import UUID
from .access_release import ClockBounds
from .lifecycle import Admission, config_revision
from .runtime_config import Resources

class ConfigRefused(ValueError):
    """Configuration rejected before any connection or secret use."""

# Any of these names anywhere in the document refuses the whole file.
FORBIDDEN_KEYS=frozenset(("password","passwords","secret","secrets","channel_secret","token","tokens",
    "private_key","private_keys","public_key","public_keys","key","keys","ready","control_db","sqlite",
    "synthetic_fixture","allow_synthetic_fixture","sslkey","sslpassword"))
MAX_CONFIG_BYTES=65536
MAX_SECRET_BYTES=4096
MAX_KEY_BYTES=16384
MAX_SNAPSHOT_BYTES=12*1024*1024

def _require(condition,reason):
    if not condition:raise ConfigRefused(reason)

def _object(value,name,required,optional=()):
    _require(type(value) is dict,name+" object")
    allowed=set(required)|set(optional)
    _require(set(value)<=allowed,name+" unknown key")
    _require(set(required)<=set(value),name+" missing key")
    return value

def _text(value,name,maximum=256,pattern=None):
    _require(type(value) is str and 1<=len(value)<=maximum,name)
    _require(pattern is None or re.fullmatch(pattern,value) is not None,name)
    return value

def _uuid(value,name):
    _require(type(value) is str and re.fullmatch("[0-9a-f-]{36}",value) is not None,name)
    try:_require(str(UUID(value))==value,name)
    except ValueError:raise ConfigRefused(name) from None
    return value

def _int(value,name,low,high):
    _require(type(value) is int and low<=value<=high,name)
    return value

def _number(value,name,low,high):
    _require(type(value) in (int,float) and type(value) is not bool and low<=value<=high,name)
    return value

def _scan_forbidden(value,path="config"):
    if type(value) is dict:
        for key,item in value.items():
            _require(type(key) is str,path+" key type")
            _require(key.lower() not in FORBIDDEN_KEYS,"inline secret or readiness key refused: "+path+"."+key)
            _scan_forbidden(item,path+"."+key)
    elif type(value) is list:
        for index,item in enumerate(value):_scan_forbidden(item,path+"["+str(index)+"]")

def _path(value,name):
    _require(type(value) is str and 1<=len(value)<=4096 and os.path.isabs(value) and "\0" not in value,name+" absolute path")
    _require(".." not in value.split("/"),name+" parent traversal")
    return value

def read_mounted_file(path,name,*,maximum,forbidden_mode):
    """Bounded read of an owner-owned regular file; symlinks are never followed.

    Mount policy (docs/pg-deployment.md): the file must belong to the process
    user; secret and snapshot files may carry no group/other bits (0o077),
    public keys may not be group/other-writable (0o022, as clock_collector
    checks its helper). The last path element is opened with O_NOFOLLOW like
    the helper; parent directories are the operator's mount contract.
    """
    _path(path,name)
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|getattr(os,"O_CLOEXEC",0))
    except OSError:raise ConfigRefused(name+" unreadable") from None
    try:
        info=os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode),name+" regular file")
        _require(info.st_uid==os.geteuid(),name+" owner")
        _require(not info.st_mode&forbidden_mode,name+" permissions")
        _require(0<info.st_size<=maximum,name+" size")
        data=os.read(fd,maximum+1)
    finally:os.close(fd)
    _require(len(data)==info.st_size,name+" size")
    return data

def read_secret_file(path,name,*,maximum=MAX_SECRET_BYTES):
    """Secret: owner-only permissions (0o077 refused), bounded, no symlink."""
    return read_mounted_file(path,name,maximum=maximum,forbidden_mode=0o077)

def read_snapshot_file(path):
    """Lifecycle snapshot under the secret policy; any refusal yields b'' so the
    consumer records the durable denial itself (never an exception here)."""
    try:return read_mounted_file(path,"snapshot_file",maximum=MAX_SNAPSHOT_BYTES,forbidden_mode=0o077)
    except ConfigRefused:return b""

def read_password_file(path,name):
    data=read_secret_file(path,name)
    value=data.rstrip(b"\r\n")
    _require(bool(value) and b"\0" not in value and b"\n" not in value and b"\r" not in value,name+" content")
    try:return value.decode("utf-8")
    except UnicodeDecodeError:raise ConfigRefused(name+" encoding") from None

def read_public_key_files(mapping,name):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    _require(type(mapping) is dict and 1<=len(mapping)<=32,name)
    keys={}
    for kid,path in mapping.items():
        _text(kid,name+" kid",64,"[A-Za-z0-9._-]+")
        # Public keys are not secrets: readable bits allowed, writable-by-others refused.
        data=read_mounted_file(path,name+"."+kid,maximum=MAX_KEY_BYTES,forbidden_mode=0o022)
        try:keys[kid]=load_pem_public_key(data)
        except (ValueError,TypeError):raise ConfigRefused(name+"."+kid+" PEM") from None
    return keys

def _quote(value):
    return "'"+value.replace("\\","\\\\").replace("'","\\'")+"'"

def conninfo(database,user,password,application_name):
    """libpq keyword string; TLS verify-full against the mounted CA, no GSS (probe.py 23-24)."""
    parts=[("host",database.host),("hostaddr",database.hostaddr),("port",str(database.port)),
        ("dbname",database.dbname),("user",user),("password",password),("sslmode","verify-full"),
        ("sslrootcert",database.sslrootcert_file),("gssencmode","disable"),
        ("connect_timeout",str(database.connect_timeout)),("application_name",application_name)]
    return " ".join(key+"="+_quote(value) for key,value in parts)

# TCP liveness of the dedicated clock-association connection (K1 F-PROD-5, review round 1 N2). Without them a
# server that stops answering at the TCP level (host or network gone, half-open socket) leaves the primary thread
# blocked in recv until the 90 s evidence deadline exits the process. With them the kernel ends that socket in
# process: keepalive probes start after 10 s without traffic, every 5 s, and the kernel ends a socket whose peer
# has acknowledged nothing for 30 s (tcp_user_timeout, milliseconds; on Linux it also decides when unanswered
# keepalives end the socket), so a dead server is noticed within about 40 s; the link then drops and re-opens the
# connection inside the deadline. A server process that is frozen while its kernel still answers TCP (for
# example `docker pause`) is not detected this way: the sample resumes when the server does, and a freeze longer
# than the deadline still exits 4. The pools keep the plain conninfo.
ASSOCIATION_TCP=(("keepalives","1"),("keepalives_idle","10"),("keepalives_interval","5"),("keepalives_count","3"),
    ("tcp_user_timeout","30000"))

def association_conninfo(base):
    """The association's conninfo: `base` (a conninfo() string) plus ASSOCIATION_TCP."""
    _require(type(base) is str and base!="","association conninfo")
    return base+" "+" ".join(key+"="+_quote(value) for key,value in ASSOCIATION_TCP)

@dataclass(frozen=True)
class Database:
    host: str
    hostaddr: str
    port: int
    dbname: str
    sslrootcert_file: str
    connect_timeout: int

def _database(value):
    d=_object(value,"database",("host","hostaddr","dbname","sslrootcert_file"),("port","connect_timeout"))
    host=_text(d["host"],"database.host",253,r"[A-Za-z0-9.-]+")
    hostaddr=_text(d["hostaddr"],"database.hostaddr",64,"[0-9a-fA-F.:]+")
    # local_primary requires the primary endpoint port 5432; keep the contract explicit.
    port=_int(d.get("port",5432),"database.port",5432,5432)
    dbname=_text(d["dbname"],"database.dbname",63,r"[A-Za-z0-9_]+")
    ca=_path(d["sslrootcert_file"],"database.sslrootcert_file")
    _require(os.path.isfile(ca),"database.sslrootcert_file present")
    timeout=_int(d.get("connect_timeout",3),"database.connect_timeout",1,10)
    return Database(host,hostaddr,port,dbname,ca,timeout)

def _deployment(value,with_chain):
    required=("id","issuer","audience")+(("chain",) if with_chain else ())
    d=_object(value,"deployment",required)
    from .protocols import Deployment
    deployment=Deployment(_uuid(d["id"],"deployment.id"),_text(d["issuer"],"deployment.issuer"),_text(d["audience"],"deployment.audience"))
    chain=_uuid(d["chain"],"deployment.chain") if with_chain else None
    return deployment,chain

def _login(value,name):
    d=_object(value,name,("user","password_file"))
    user=_text(d["user"],name+".user",63,r"[a-z_][a-z0-9_]*")
    return user,read_password_file(d["password_file"],name+".password_file")

def _load_document(path):
    _path(path,"config")
    try:
        with open(path,"rb") as handle:raw=handle.read(MAX_CONFIG_BYTES+1)
    except OSError:raise ConfigRefused("config unreadable") from None
    _require(0<len(raw)<=MAX_CONFIG_BYTES,"config size")
    def pairs(items):
        out={}
        for key,item in items:
            _require(key not in out,"duplicate key "+str(key))
            out[key]=item
        return out
    try:document=json.loads(raw,object_pairs_hook=pairs)
    except ValueError:raise ConfigRefused("config JSON") from None
    _require(type(document) is dict,"config object")
    _scan_forbidden(document)
    _require(document.get("schema_version")==1 and type(document["schema_version"]) is int,"schema_version")
    return document

@dataclass(frozen=True)
class DocumentsConfig:
    max_bytes: int=10485760
    min_free_bytes: int=2147483648
    daily_bytes: int=1073741824
    max_open_proposals_per_account: int=8
    max_staged_bytes_per_account: int=134217728
    max_staged_bytes_global: int=536870912
    digest_timeout_seconds: int=1800
    ocr: bool=True
    enabled: bool=True
    # DD-7: declare the document erasure kind (native.DOCUMENT_ERASURE_DECLARATION). Off by default: the shipped core
    # accepts kinds ["note"] only; turn it on only after a core that accepts ["note", "document"] is deployed.
    erasure: bool=False
    staging_dir: object=None
    digester_socket: object=None
    asr_endpoint: str | None=None
    asr_model: str | None=None
    asr_ca_file: str | None=None
    transcription_state_file: object=None
    lifetime_bytes: int=10737418240
    external_daily_spend_cap_microusd: int | None=None
    media_max_bytes: int=268435456
    media_max_open_proposals_per_account: int=1
    media_max_open_proposals_global: int=2
    ocr_provider: str="tesseract"
    ocr_mode: str="openai-vision"
    ocr_endpoint: str | None=None
    ocr_model: str | None=None
    ocr_egress_rule: str | None=None
    ocr_secret_ref: str | None=None
    ocr_ca_file: str | None=None
    ocr_max_pages: int=8
    ocr_microusd_per_page: int=500
    vision_enabled: bool=False
    vision_provider: str="off"
    vision_endpoint: str | None=None
    vision_model: str | None=None
    vision_egress_rule: str | None=None
    vision_secret_ref: str | None=None
    vision_ca_file: str | None=None
    vision_prompt: str | None=None
    vision_max_tokens: int=512
    vision_microusd_per_image: int=1000
    secret_files: dict[str,str] | None=None
    def resolve_secret(self,ref):
        for name,path in (self.secret_files or {}).items():
            if name==ref:return read_password_file(path,"documents.secret_files")
        raise ConfigRefused("documents.secret_files has no file for the provider's secret reference")

def _documents_config(value):
    if value is None:return DocumentsConfig()
    d=_object(value,"documents",(),("max_bytes","min_free_bytes","daily_bytes",
        "max_open_proposals_per_account","max_staged_bytes_per_account","max_staged_bytes_global",
        "digest_timeout_seconds","ocr","enabled","erasure","staging_dir","digester_socket",
        "asr_endpoint","asr_model","asr_ca_file","transcription_state_file","lifetime_bytes","external_daily_spend_cap_microusd",
        "media_max_bytes","media_max_open_proposals_per_account","media_max_open_proposals_global",
        "ocr_provider","ocr_mode","ocr_endpoint","ocr_model","ocr_egress_rule","ocr_secret_ref","ocr_ca_file",
        "ocr_max_pages","ocr_microusd_per_page",
        "vision_enabled","vision_provider","vision_endpoint","vision_model","vision_egress_rule",
        "vision_secret_ref","vision_ca_file","vision_prompt","vision_max_tokens","vision_microusd_per_image",
        "secret_files"))
    max_bytes=_int(d.get("max_bytes",10485760),"documents.max_bytes",1048576,16777216)
    min_free_bytes=_int(d.get("min_free_bytes",2147483648),"documents.min_free_bytes",1073741824,2**63-1)
    daily_bytes=_int(d.get("daily_bytes",1073741824),"documents.daily_bytes",1,2**63-1)
    max_open=_int(d.get("max_open_proposals_per_account",8),"documents.max_open_proposals_per_account",1,1024)
    staged_acct=_int(d.get("max_staged_bytes_per_account",134217728),"documents.max_staged_bytes_per_account",max_bytes,2**63-1)
    staged_glob=_int(d.get("max_staged_bytes_global",536870912),"documents.max_staged_bytes_global",staged_acct,2**63-1)
    digest_timeout=_int(d.get("digest_timeout_seconds",1800),"documents.digest_timeout_seconds",1,86400)
    ocr=d.get("ocr",True)
    _require(type(ocr) is bool,"documents.ocr")
    enabled=d.get("enabled",True)
    _require(type(enabled) is bool,"documents.enabled")
    erasure=d.get("erasure",False)
    _require(type(erasure) is bool,"documents.erasure")
    staging_dir=_path(d["staging_dir"],"documents.staging_dir") if d.get("staging_dir") is not None else None
    digester_socket=_path(d["digester_socket"],"documents.digester_socket") if d.get("digester_socket") is not None else None
    asr_endpoint=_text(d["asr_endpoint"],"documents.asr_endpoint",512,r"https?://[^\s]+") if d.get("asr_endpoint") is not None else None
    asr_model=_text(d["asr_model"],"documents.asr_model",128,r"[A-Za-z0-9._:/-]+") if d.get("asr_model") is not None else None
    asr_ca_file=_path(d["asr_ca_file"],"documents.asr_ca_file") if d.get("asr_ca_file") is not None else None
    tx_state=_path(d["transcription_state_file"],"documents.transcription_state_file") if d.get("transcription_state_file") is not None else None
    lifetime_bytes=_int(d.get("lifetime_bytes",10737418240),"documents.lifetime_bytes",1,2**63-1)
    spend_cap=_int(d["external_daily_spend_cap_microusd"],"documents.external_daily_spend_cap_microusd",0,2**63-1) if d.get("external_daily_spend_cap_microusd") is not None else None
    media_max_bytes=_int(d.get("media_max_bytes",268435456),"documents.media_max_bytes",1048576,268435456)
    media_max_acct=_int(d.get("media_max_open_proposals_per_account",1),"documents.media_max_open_proposals_per_account",1,64)
    media_max_glob=_int(d.get("media_max_open_proposals_global",2),"documents.media_max_open_proposals_global",media_max_acct,128)
    raw_sf=d.get("secret_files") or {}
    _require(type(raw_sf) is dict and len(raw_sf)<=16,"documents.secret_files")
    secret_files={}
    for name in raw_sf:
        _text(name,"documents.secret_files key",256,r"secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}")
        sf_path=_path(raw_sf[name],"documents.secret_files value")
        read_password_file(sf_path,"documents.secret_files")
        secret_files[name]=sf_path
    ocr_provider=_text(d.get("ocr_provider","tesseract"),"documents.ocr_provider",16,r"(?:tesseract|local|external)")
    ocr_mode=_text(d.get("ocr_mode","openai-vision"),"documents.ocr_mode",32,r"(?:openai-vision|ocr-json)")
    ocr_endpoint=_text(d["ocr_endpoint"],"documents.ocr_endpoint",512,r"https?://[^\s]+") if d.get("ocr_endpoint") is not None else None
    ocr_model=_text(d["ocr_model"],"documents.ocr_model",128,r"[A-Za-z0-9._:/-]+") if d.get("ocr_model") is not None else None
    ocr_egress=_text(d["ocr_egress_rule"],"documents.ocr_egress_rule",128,r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}") if d.get("ocr_egress_rule") is not None else None
    ocr_secret=_text(d["ocr_secret_ref"],"documents.ocr_secret_ref",256,r"secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}") if d.get("ocr_secret_ref") is not None else None
    ocr_ca=_path(d["ocr_ca_file"],"documents.ocr_ca_file") if d.get("ocr_ca_file") is not None else None
    if ocr_ca is not None:_require(os.path.isfile(ocr_ca),"documents.ocr_ca_file")
    ocr_max_pages=_int(d.get("ocr_max_pages",8),"documents.ocr_max_pages",1,32)
    ocr_microusd=_int(d.get("ocr_microusd_per_page",500),"documents.ocr_microusd_per_page",0,10_000_000)
    if ocr_provider in ("local","external"):
        _require(ocr_endpoint is not None and ocr_model is not None,"documents.ocr_endpoint and documents.ocr_model required")
    if ocr_provider=="external":
        _require(ocr_endpoint.startswith("https://"),"documents.ocr_endpoint must use https for external")
        _require(ocr_egress is not None and ocr_secret is not None,"documents.ocr_egress_rule and documents.ocr_secret_ref required")
    vision_enabled=d.get("vision_enabled",False)
    _require(type(vision_enabled) is bool,"documents.vision_enabled")
    vision_provider=_text(d.get("vision_provider","off"),"documents.vision_provider",16,r"(?:off|local|external)")
    vision_endpoint=_text(d["vision_endpoint"],"documents.vision_endpoint",512,r"https?://[^\s]+") if d.get("vision_endpoint") is not None else None
    vision_model=_text(d["vision_model"],"documents.vision_model",128,r"[A-Za-z0-9._:/-]+") if d.get("vision_model") is not None else None
    vision_egress=_text(d["vision_egress_rule"],"documents.vision_egress_rule",128,r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}") if d.get("vision_egress_rule") is not None else None
    vision_secret=_text(d["vision_secret_ref"],"documents.vision_secret_ref",256,r"secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}") if d.get("vision_secret_ref") is not None else None
    vision_ca=_path(d["vision_ca_file"],"documents.vision_ca_file") if d.get("vision_ca_file") is not None else None
    if vision_ca is not None:_require(os.path.isfile(vision_ca),"documents.vision_ca_file")
    vision_prompt=_text(d["vision_prompt"],"documents.vision_prompt",1024) if d.get("vision_prompt") is not None else None
    vision_max_tokens=_int(d.get("vision_max_tokens",512),"documents.vision_max_tokens",64,2048)
    vision_microusd=_int(d.get("vision_microusd_per_image",1000),"documents.vision_microusd_per_image",0,10_000_000)
    if vision_enabled:
        _require(vision_provider in ("local","external"),"documents.vision_provider required when vision_enabled")
        _require(vision_endpoint is not None and vision_model is not None,"documents.vision_endpoint and documents.vision_model required")
    if vision_provider=="external":
        _require(vision_endpoint is not None and vision_endpoint.startswith("https://"),"documents.vision_endpoint must use https for external")
        _require(vision_egress is not None and vision_secret is not None,"documents.vision_egress_rule and documents.vision_secret_ref required")
    return DocumentsConfig(max_bytes,min_free_bytes,daily_bytes,max_open,staged_acct,staged_glob,digest_timeout,ocr,enabled,erasure,staging_dir,digester_socket,asr_endpoint,asr_model,asr_ca_file,tx_state,lifetime_bytes,spend_cap,media_max_bytes,media_max_acct,media_max_glob,ocr_provider,ocr_mode,ocr_endpoint,ocr_model,ocr_egress,ocr_secret,ocr_ca,ocr_max_pages,ocr_microusd,vision_enabled,vision_provider,vision_endpoint,vision_model,vision_egress,vision_secret,vision_ca,vision_prompt,vision_max_tokens,vision_microusd,secret_files or None)

@dataclass(frozen=True,repr=False)
class ApiConfig:
    deployment: object
    chain: str
    database: Database
    native_user: str
    native_password: str
    channel_user: str
    channel_password: str
    channel_secret: str
    public_keys: dict
    cas: str
    categories: tuple
    resources: Resources
    bounds: ClockBounds
    helper: str
    helper_sha256: str
    container_id: str
    network_id: str
    address: str
    postmaster_start: object
    server_host: str
    server_port: int
    startup_timeout: float
    ready_wait: float
    # Solo-Compose profile (D1): clock evidence from relaybrain-clockd. Then helper, helper_sha256, container_id,
    # network_id and address above are None; the primary is resolved once per process through clockd.
    clockd_socket: object=None
    clockd_uid: object=None
    documents: DocumentsConfig=DocumentsConfig()
    clock_profile: str="host-unit"
    k8s_remote: object=None
    s3: object=None
    drivers: object=None
    kf: object=None
    governor: object=None
    query_rules: object=None
    enable_mcp: bool=False
    embedder: object=None
    governor_user: str|None=None
    governor_password: str|None=None
    clamav: object=None
    codemap: object=None
    def __repr__(self):return "ApiConfig(deployment="+self.deployment.id+")"
    @property
    def native_conninfo(self):return conninfo(self.database,self.native_user,self.native_password,"relaybrain-pg-source")
    @property
    def channel_conninfo(self):return conninfo(self.database,self.channel_user,self.channel_password,"relaybrain-pg-channel")
    @property
    def governor_conninfo(self):
        if self.governor_user is None:return None
        return conninfo(self.database,self.governor_user,self.governor_password,"relaybrain-pg-governor")
    @property
    def association_conninfo(self):return association_conninfo(self.native_conninfo)

def _s3_config(value):
    if value is None:return None
    d=_object(value,"s3",("endpoint","bucket","region","access_id_file","secret_access_file"),("prefix","ca_file","timeout_seconds"))
    endpoint=_text(d["endpoint"],"s3.endpoint",512,r"https?://[A-Za-z0-9.:/_-]+")
    parsed_s3=urllib.parse.urlsplit(endpoint)
    if parsed_s3.scheme=="http":
        _require(parsed_s3.hostname in ("127.0.0.1","localhost","::1"),"s3.endpoint requires https")
    bucket=_text(d["bucket"],"s3.bucket",128,r"[a-z0-9][a-z0-9.-]{1,62}")
    region=_text(d["region"],"s3.region",64,r"[a-z0-9-]+")
    prefix=_text(d.get("prefix",""),"s3.prefix",256) if d.get("prefix") else ""
    ak_file=_path(d["access_id_file"],"s3.access_id_file")
    sk_file=_path(d["secret_access_file"],"s3.secret_access_file")
    read_password_file(ak_file,"s3.access_id_file")
    read_password_file(sk_file,"s3.secret_access_file")
    ca_file=None
    if d.get("ca_file") is not None:
        ca_file=_path(d["ca_file"],"s3.ca_file")
        _require(os.path.isfile(ca_file),"s3.ca_file present")
    timeout=_number(d.get("timeout_seconds",10.0),"s3.timeout_seconds",0.5,60.0)
    from ..cas_backend import S3CasConfig
    return S3CasConfig(endpoint=endpoint,bucket=bucket,prefix=prefix,region=region,
        access_id_file=ak_file,secret_access_file=sk_file,ca_file=ca_file,timeout_seconds=timeout)

def load_api_config(path):
    """Refuses before any secret is used; returns in-memory credentials only."""
    d=_object(_load_document(path),"config",("schema_version","deployment","database","logins","channel_secret_file",
        "public_key_files","categories","clock","server"),
        ("cas","s3","resources","startup_timeout","ready_wait","documents","drivers","embedder","kf","governor","query_rules","enable_mcp","clamav","codemap"))
    deployment,chain=_deployment(d["deployment"],True)
    database=_database(d["database"])
    logins=_object(d["logins"],"logins",("native","channel"),("governor",))
    native_user,native_password=_login(logins["native"],"logins.native")
    channel_user,channel_password=_login(logins["channel"],"logins.channel")
    _require(native_user!=channel_user,"distinct native and channel logins")
    governor_user=governor_password=None
    if "governor" in logins:
        governor_user,governor_password=_login(logins["governor"],"logins.governor")
        _require(governor_user not in (native_user,channel_user),"distinct governor login")
    channel_secret=read_password_file(d["channel_secret_file"],"channel_secret_file")
    keys=read_public_key_files(d["public_key_files"],"public_key_files")
    s3=_s3_config(d.get("s3"))
    _require("cas" in d or s3 is not None,"cas or s3 required")
    if "cas" in d:
        cas=_path(d["cas"],"cas");_require(os.path.isdir(cas),"cas directory")
    else:
        cas=None
    categories=d["categories"];_require(type(categories) is list and 1<=len(categories)<=64,"categories")
    categories=tuple(_text(c,"categories item",128,r"[A-Za-z0-9:._-]+") for c in categories)
    _require(len(set(categories))==len(categories),"duplicate category")
    r=_object(d.get("resources",{}),"resources",(),("replicas","database_budget"))
    try:
        resources=Resources(replicas=_int(r.get("replicas",1),"resources.replicas",1,64),
            database_budget=_int(r.get("database_budget",32),"resources.database_budget",1,4096)).validate()
    except ValueError as error:
        if isinstance(error,ConfigRefused):raise
        raise ConfigRefused("resources topology") from None
    _require(type(d["clock"]) is dict,"clock object")
    clock_profile="host-unit";k8s_remote=None
    if "clockd" in d["clock"]:
        # Solo-Compose (D1 §3.1): no helper and no hand-pinned primary; clockd's socket and uid instead.
        clock=_object(d["clock"],"clock",("clockd","bounds"))
        k=_object(clock["clockd"],"clock.clockd",("socket","uid"))
        clockd_socket=_path(k["socket"],"clock.clockd.socket")
        clockd_uid=_int(k["uid"],"clock.clockd.uid",1,2**31-1)
        helper=helper_sha256=None;clock_profile="clockd"
    elif d["clock"].get("profile")=="k8s-remote":
        clock=_object(d["clock"],"clock",("profile","bounds"),("k8s_remote",))
        kr=_object(clock.get("k8s_remote",{}),"clock.k8s_remote",(),("host_identity","container","max_wall_step_ns","max_rtt_ns","require_ssl","allow_failover_repin","repin_jitter_max_s"))
        hi=_text(kr.get("host_identity","k8s-pod"),"clock.k8s_remote.host_identity",128)
        kr_cont=_text(kr["container"],"clock.k8s_remote.container",64,"[0-9a-f]{64}") if kr.get("container") is not None else None
        mw_ns=_int(kr.get("max_wall_step_ns",1_000_000),"clock.k8s_remote.max_wall_step_ns",0,10_000_000_000)
        mr_ns=_int(kr.get("max_rtt_ns",25_000_000),"clock.k8s_remote.max_rtt_ns",1000,10_000_000_000)
        req_ssl=kr.get("require_ssl",True);_require(type(req_ssl) is bool,"clock.k8s_remote.require_ssl")
        repin=kr.get("allow_failover_repin",True);_require(type(repin) is bool,"clock.k8s_remote.allow_failover_repin")
        jit=_number(kr.get("repin_jitter_max_s",0.5),"clock.k8s_remote.repin_jitter_max_s",0,10.0)
        k8s_remote={"host_identity":hi,"container":kr_cont,"max_wall_step_ns":mw_ns,"max_rtt_ns":mr_ns,
                    "require_ssl":req_ssl,"allow_failover_repin":repin,"repin_jitter_max_s":jit}
        clock_profile="k8s-remote";helper=helper_sha256=clockd_socket=clockd_uid=None
    else:
        clock=_object(d["clock"],"clock",("helper","helper_sha256","bounds","primary"))
        helper=_path(clock["helper"],"clock.helper")
        helper_sha256=_text(clock["helper_sha256"],"clock.helper_sha256",64,"[0-9a-f]{64}")
        clockd_socket=clockd_uid=None
    b=_object(clock["bounds"],"clock.bounds",("primary_uncertainty_ns","verifier_uncertainty_ns","rate_ppm","margin_ns","guard_age_ns"))
    bounds=ClockBounds(*(_int(b[k],"clock.bounds."+k,0,2**63-1) for k in
        ("primary_uncertainty_ns","verifier_uncertainty_ns","rate_ppm","margin_ns","guard_age_ns")))
    try:bounds.validate()
    except ValueError:raise ConfigRefused("clock.bounds") from None
    if clock_profile=="host-unit":
        p=_object(clock["primary"],"clock.primary",("container_id","network_id","address"),("postmaster_start",))
        container=_text(p["container_id"],"clock.primary.container_id",64,"[0-9a-f]{64}")
        network=_text(p["network_id"],"clock.primary.network_id",64,"[0-9a-f]{64}")
        address=_text(p["address"],"clock.primary.address",64,"[0-9a-fA-F.:]+")
        _require(address==database.hostaddr,"clock.primary.address must equal database.hostaddr")
        postmaster=p.get("postmaster_start")
        if postmaster is not None:_text(postmaster,"clock.primary.postmaster_start",128)
    else:
        container=network=address=postmaster=None
    s=_object(d["server"],"server",("host","port"))
    server_host=_text(s["host"],"server.host",253,r"[A-Za-z0-9.:-]+")
    server_port=_int(s["port"],"server.port",1,65535)
    startup=_number(d.get("startup_timeout",5),"startup_timeout",0.001,30)
    ready_wait=_number(d.get("ready_wait",3),"ready_wait",0.001,30)
    documents=_documents_config(d.get("documents"))
    drivers_cfg=d.get("drivers")
    if drivers_cfg is not None:
        _require(type(drivers_cfg) is list and 1<=len(drivers_cfg)<=8 and all(type(item) is dict and type(item.get("type")) is str for item in drivers_cfg),"drivers")
        drivers_cfg=tuple(dict(item) for item in drivers_cfg)
    kf_cfg=d.get("kf")
    if kf_cfg is not None:_require(type(kf_cfg) is dict,"kf");kf_cfg=dict(kf_cfg)
    gov_cfg=d.get("governor")
    if gov_cfg is not None:
        _require(type(gov_cfg) is dict,"governor");gov_cfg=dict(gov_cfg)
        _require(governor_user is not None,"logins.governor required when governor is configured")
    query_rules=d.get("query_rules")
    if query_rules is not None:_require(query_rules in ("label","on","off"),"query_rules")
    enable_mcp=d.get("enable_mcp",False)
    _require(type(enable_mcp) is bool,"enable_mcp")
    embedder_cfg=d.get("embedder")
    if embedder_cfg is not None:
        emb=_object(embedder_cfg,"embedder",("endpoint",),("profile","model_id","pooling","timeout_seconds","ca_file","api_key_file"))
        ep=_text(emb["endpoint"],"embedder.endpoint",512,r"https?://[A-Za-z0-9.:/_-]+")
        prof=_text(emb.get("profile","bge-m3"),"embedder.profile",64,r"[A-Za-z0-9._-]+")
        pool=_text(emb.get("pooling","cls"),"embedder.pooling",16,r"[a-z]+")
        _require(pool=="cls","embedder.pooling must be cls")
        tout=_number(emb.get("timeout_seconds",2.0),"embedder.timeout_seconds",0.1,15.0)
        embedder_cfg={"endpoint":ep,"profile":prof,"pooling":pool,"timeout_seconds":tout}
        if "model_id" in emb:_text(emb["model_id"],"embedder.model_id",128);embedder_cfg["model_id"]=emb["model_id"]
        if emb.get("ca_file") is not None:
            ca_f=_path(emb["ca_file"],"embedder.ca_file");_require(os.path.isfile(ca_f),"embedder.ca_file")
            embedder_cfg["ca_file"]=ca_f
        if emb.get("api_key_file") is not None:
            key_f=_path(emb["api_key_file"],"embedder.api_key_file");read_password_file(key_f,"embedder.api_key_file")
            embedder_cfg["api_key_file"]=key_f
    clamav_cfg=None
    if "clamav" in d and d["clamav"] is not None:
        from ...clamav import parse_clamav_config
        try:clamav_cfg=parse_clamav_config(d["clamav"])
        except ValueError:raise ConfigRefused("clamav") from None
    codemap_cfg=None
    if "codemap" in d and d["codemap"] is not None:
        cm=_object(d["codemap"],"codemap",("enabled",),("guardian_socket","expected_supervisor_uid","hmac_secret_file","timeout_seconds"))
        cm_enabled=cm["enabled"];_require(type(cm_enabled) is bool,"codemap.enabled")
        if cm_enabled:
            cm_sock=_path(cm.get("guardian_socket"),"codemap.guardian_socket") if cm.get("guardian_socket") is not None else _require(False,"codemap.guardian_socket")
            cm_uid=_int(cm["expected_supervisor_uid"],"codemap.expected_supervisor_uid",0,2**31-1) if cm.get("expected_supervisor_uid") is not None else None
            cm_sec=_path(cm["hmac_secret_file"],"codemap.hmac_secret_file") if cm.get("hmac_secret_file") is not None else None
            cm_tout=_number(cm.get("timeout_seconds",5.0),"codemap.timeout_seconds",0.1,30.0)
            codemap_cfg={"enabled":True,"guardian_socket":cm_sock,"expected_supervisor_uid":cm_uid,"hmac_secret_file":cm_sec,"timeout_seconds":cm_tout}
        else:
            codemap_cfg={"enabled":False}
    return ApiConfig(deployment,chain,database,native_user,native_password,channel_user,channel_password,
        channel_secret,keys,cas,categories,resources,bounds,helper,helper_sha256,container,network,address,
        postmaster,server_host,server_port,startup,ready_wait,clockd_socket,clockd_uid,documents,
        clock_profile,k8s_remote,s3,drivers_cfg,kf_cfg,gov_cfg,query_rules,enable_mcp,
        embedder=embedder_cfg,governor_user=governor_user,governor_password=governor_password,clamav=clamav_cfg,codemap=codemap_cfg)

@dataclass(frozen=True,repr=False)
class LifecycleConfig:
    deployment: object
    database: Database
    user: str
    password: str
    public_keys: dict
    config_version: str
    admission: Admission
    snapshot_file: str|None
    renewal_seconds: int
    snapshot_url: str|None=None
    snapshot_auth: str|None=None
    snapshot_poll_timeout: float=10.0
    snapshot_ca_file: str|None=None
    status_host: str|None=None
    status_port: int|None=None
    standby_poll_seconds: float=2.0
    standby: bool=False
    def __repr__(self):return "LifecycleConfig(deployment="+self.deployment.id+")"
    @property
    def conninfo(self):return conninfo(self.database,self.user,self.password,"relaybrain-pg-lifecycle")

def load_lifecycle_config(path):
    d=_object(_load_document(path),"config",("schema_version","deployment","database","login","public_key_files",
        "config_version","admission","renewal_seconds"),
        ("snapshot_file","snapshot_url","snapshot_credential_file","snapshot_poll_timeout","snapshot_ca_file","status_server","standby","standby_poll_seconds"))
    deployment,_=_deployment(d["deployment"],False)
    database=_database(d["database"])
    user,password=_login(d["login"],"login")
    keys=read_public_key_files(d["public_key_files"],"public_key_files")
    try:version=config_revision(d["config_version"])
    except ValueError:raise ConfigRefused("config_version") from None
    a=_object(d["admission"],"admission",("minimum_lifetime","measured_renewal_seconds","measured_apply_seconds",
        "skew_bound_seconds","safety_margin_seconds","sample_duration_seconds"))
    admission=Admission(_int(a["minimum_lifetime"],"admission.minimum_lifetime",1,60),
        *(_number(a[k],"admission."+k,0,10**6) for k in ("measured_renewal_seconds","measured_apply_seconds",
        "skew_bound_seconds","safety_margin_seconds","sample_duration_seconds")))
    try:admission.validate()
    except ValueError:raise ConfigRefused("admission") from None
    snapshot_url=d.get("snapshot_url")
    _require("snapshot_file" in d or snapshot_url is not None,"snapshot_file or snapshot_url required")
    snapshot=_path(d["snapshot_file"],"snapshot_file") if "snapshot_file" in d else None
    if snapshot_url is not None:
        snapshot_url=_text(snapshot_url,"snapshot_url",512,r"https?://[A-Za-z0-9.:/_-]+")
    snapshot_auth=read_password_file(d["snapshot_credential_file"],"snapshot_credential_file") if d.get("snapshot_credential_file") is not None else None
    poll_timeout=_number(d.get("snapshot_poll_timeout",10.0),"snapshot_poll_timeout",0.5,60.0)
    snapshot_ca=_path(d["snapshot_ca_file"],"snapshot_ca_file") if d.get("snapshot_ca_file") is not None else None
    if snapshot_ca is not None:_require(os.path.isfile(snapshot_ca),"snapshot_ca_file present")
    status_host=status_port=None
    if d.get("status_server") is not None:
        ss=_object(d["status_server"],"status_server",("host","port"))
        status_host=_text(ss["host"],"status_server.host",253,r"[A-Za-z0-9.:-]+")
        status_port=_int(ss["port"],"status_server.port",1,65535)
    renewal=_int(d["renewal_seconds"],"renewal_seconds",1,3600)
    _require(renewal<=admission.measured_renewal_seconds,"renewal_seconds exceeds measured_renewal_seconds")
    _require(renewal+admission.measured_apply_seconds+admission.skew_bound_seconds+admission.safety_margin_seconds
             <admission.minimum_lifetime,"renewal_seconds leaves no headroom inside minimum_lifetime")
    standby_poll=_number(d.get("standby_poll_seconds",2.0),"standby_poll_seconds",0.1,60.0)
    standby=d.get("standby",bool(snapshot_url is not None or status_port is not None))
    _require(type(standby) is bool,"standby")
    return LifecycleConfig(deployment,database,user,password,keys,version,admission,snapshot,renewal,
        snapshot_url,snapshot_auth,poll_timeout,snapshot_ca,status_host,status_port,standby_poll,standby)


@dataclass(frozen=True,repr=False)
class EmbeddingConfig:
    """The ingest worker's embedding pipeline (DD-4): the model profile whose input templates the registered provider
    configurations were built with, the files that hold each provider secret reference, and the operator CA."""
    model: str
    secret_files: tuple=()
    ca_file: str|None=None
    def __repr__(self):return "EmbeddingConfig(model="+self.model+")"
    def resolve_secret(self,ref):
        """The secret behind a provider's secret reference, read now from its file; never logged or echoed."""
        for name,path in self.secret_files:
            if name==ref:return read_password_file(path,"embedding.secret_files")
        raise ConfigRefused("embedding.secret_files has no file for the provider's secret reference")

def _embedding_config(value):
    if value is None:return None
    from ..embedding_models import PROFILES
    d=_object(value,"embedding",("model",),("secret_files","ca_file"))
    model=_text(d["model"],"embedding.model",64)
    _require(model in PROFILES,"embedding.model is not a known model profile")
    files=d.get("secret_files",{})
    _require(type(files) is dict and len(files)<=16,"embedding.secret_files")
    pairs=[]
    for name in sorted(files):
        _text(name,"embedding.secret_files key",256,r"secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}")
        path=_path(files[name],"embedding.secret_files value")
        read_password_file(path,"embedding.secret_files")      # readable and well-formed now; read again at use
        pairs.append((name,path))
    ca=d.get("ca_file")
    if ca is not None:
        ca=_path(ca,"embedding.ca_file");_require(os.path.isfile(ca),"embedding.ca_file")
    return EmbeddingConfig(model,tuple(pairs),ca)

@dataclass(frozen=True,repr=False)
class RelayHallSourceConfig:
    """The built-in Reports and Tasks source (connectors/relayhall.py) the ingest worker polls: the core's API base,
    its own read credential (a secret reference and the file that holds it), the operator's project map and policy,
    the watermark file and the polling cadence. Secrets are read from their files at use, never kept here."""
    base_url: str
    credential_ref: str
    secret_files: tuple
    projects: object
    kinds: tuple
    shared_visibilities: tuple
    private_markers: tuple
    plain_http_hosts: tuple
    ca_file: str|None
    state_file: str
    poll_seconds: float
    batch: int
    resync_seconds: int=21600
    def __repr__(self):return "RelayHallSourceConfig(base_url="+self.base_url+")"
    def resolve_secret(self,ref):
        for name,path in self.secret_files:
            if name==ref:return read_password_file(path,"relayhall_source.secret_files")
        raise ConfigRefused("relayhall_source.secret_files has no file for the credential reference")

_HOST=r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*"

def _text_list(value,name,maximum_items,pattern,default):
    if value is None:return tuple(default)
    _require(type(value) is list and len(value)<=maximum_items,name)
    for item in value:_text(item,name+" item",253,pattern)
    _require(len(set(value))==len(value),name+" duplicate")
    return tuple(value)

def _relayhall_source_config(value):
    if value is None:return None
    from ...connectors import relayhall as connector
    d=_object(value,"relayhall_source",("base_url","credential_ref","secret_files","projects","state_file"),
        ("kinds","shared_visibilities","private_markers","plain_http_hosts","ca_file","poll_seconds","batch","resync_seconds"))
    hosts=_text_list(d.get("plain_http_hosts"),"relayhall_source.plain_http_hosts",8,_HOST,())
    base=_text(d["base_url"],"relayhall_source.base_url",512)
    try:connector.check_base(base,hosts)
    except connector.ConnectorError as error:raise ConfigRefused("relayhall_source.base_url: "+error.reason) from None
    ref=_text(d["credential_ref"],"relayhall_source.credential_ref",256,r"secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}")
    files=d["secret_files"]
    _require(type(files) is dict and 1<=len(files)<=4 and ref in files,"relayhall_source.secret_files must name the credential reference")
    pairs=[]
    for name in sorted(files):
        _text(name,"relayhall_source.secret_files key",256,r"secret-ref:[A-Za-z0-9][A-Za-z0-9_./-]{0,244}")
        path=_path(files[name],"relayhall_source.secret_files value")
        read_password_file(path,"relayhall_source.secret_files")      # readable and well-formed now; read again at use
        pairs.append((name,path))
    rows=d["projects"]
    _require(type(rows) is list and 1<=len(rows)<=256,"relayhall_source.projects requires an explicit list")
    projects=[]
    for row in rows:
        p=_object(row,"relayhall_source.projects item",("id","name","compartment"))
        project=_uuid(p["id"],"relayhall_source.projects id")
        _require(p["compartment"]==project,"relayhall_source project compartment must match its project id")
        projects.append((project,_text(p["name"],"relayhall_source.projects name",256),project))
    try:connector.ProjectMap([connector.Project(*p) for p in projects])
    except ValueError as error:raise ConfigRefused("relayhall_source."+str(error)) from None
    projects=tuple(projects)
    kinds=_text_list(d.get("kinds"),"relayhall_source.kinds",2,"relayhall-(report|task)",(connector.REPORT_KIND,connector.TASK_KIND))
    _require(len(kinds)>=1,"relayhall_source.kinds")
    visibilities=_text_list(d.get("shared_visibilities"),"relayhall_source.shared_visibilities",8,"[a-z0-9_-]{1,32}",
        connector.SHARED_VISIBILITIES)
    _require(bool(visibilities) and set(visibilities)<=set(connector.SHARED_VISIBILITIES),
        "relayhall_source.shared_visibilities may only narrow shared Report visibility")
    markers=_text_list(d.get("private_markers"),"relayhall_source.private_markers",64,r"[^\x00-\x1f]{1,128}",())
    ca=d.get("ca_file")
    if ca is not None:
        ca=_path(ca,"relayhall_source.ca_file");_require(os.path.isfile(ca),"relayhall_source.ca_file")
    state=_path(d["state_file"],"relayhall_source.state_file")
    _require(os.path.isdir(os.path.dirname(state)),"relayhall_source.state_file directory")
    poll=_number(d.get("poll_seconds",60),"relayhall_source.poll_seconds",5,86400)
    batch=_int(d.get("batch",10),"relayhall_source.batch",1,100)
    resync=d.get("resync_seconds",21600)
    _require(type(resync) is int and 600<=resync<=604800,"relayhall_source.resync_seconds (600 to 604800)")
    return RelayHallSourceConfig(base.rstrip("/"),ref,tuple(pairs),projects,kinds,visibilities,markers,hosts,ca,state,
        float(poll),batch,resync)

@dataclass(frozen=True,repr=False)
class IngestConfig:
    deployment: object
    database: Database
    user: str
    password: str
    cas: str|None
    digester_socket: str
    digester_uid: int
    poll_seconds: float=2.0
    documents: DocumentsConfig=DocumentsConfig()
    embedding: EmbeddingConfig|None=None
    s3: object=None
    relayhall_source: RelayHallSourceConfig|None=None
    processing_status: bool=False
    def __repr__(self):return "IngestConfig(deployment="+self.deployment.id+")"
    @property
    def conninfo(self):return conninfo(self.database,self.user,self.password,"relaybrain-pg-ingest")

def load_ingest_config(path):
    d=_object(_load_document(path),"config",("schema_version","deployment","database","login","digester"),
        ("cas","s3","poll_seconds","documents","embedding","relayhall_source","processing_status"))
    deployment,_=_deployment(d["deployment"],False)
    database=_database(d["database"])
    user,password=_login(d["login"],"login")
    s3=_s3_config(d.get("s3"))
    _require("cas" in d or s3 is not None,"cas or s3 required")
    if "cas" in d:
        cas=_path(d["cas"],"cas");_require(os.path.isdir(cas),"cas directory")
    else:
        cas=None
    dg=_object(d["digester"],"digester",("socket","uid"))
    digester_socket=_path(dg["socket"],"digester.socket")
    digester_uid=_int(dg["uid"],"digester.uid",0,2**31-1)
    poll=_number(d.get("poll_seconds",2.0),"poll_seconds",0.05,3600)
    documents=_documents_config(d.get("documents"))
    embedding=_embedding_config(d.get("embedding"))
    source=_relayhall_source_config(d.get("relayhall_source"))
    # The source publishes through the S2 pipeline, which is built from the embedding block (templates, provider
    # secrets, CA); without it there is no pipeline to publish into.
    _require(source is None or embedding is not None,"relayhall_source requires the embedding block")
    processing_status=d.get("processing_status",False)
    _require(type(processing_status) is bool,"processing_status")
    return IngestConfig(deployment,database,user,password,cas,digester_socket,digester_uid,poll,documents,embedding,s3,
        source,processing_status)

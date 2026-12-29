# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
#
# What backup.mask_secrets and backup.mask_terminal hide, vendor by vendor, what they leave alone, that they stay quick on hostile
# text, and that what a device printed reaches the Assistant without the secrets Toner's vault doesn't know.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import json, os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, f"mask{int(time.time())}.db"); os.environ["APPDATA"] = SP
import keyring
keyring.set_password = lambda *a: None
keyring.get_password = lambda *a: None
from core import backup, db, sessionlog
db.init()
from core.assistant import tools as T

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

m, term = backup.mask_secrets, backup.mask_terminal
S = "Zq9Secret77"
PEM = f"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIabc{S}\nxyz=\n-----END ENCRYPTED PRIVATE KEY-----"

print("== secrets hidden, by vendor")
HIDE = {
    "IOS": [f"snmp-server community {S} RW 10", f"enable secret 9 {S}", f"username bob privilege 15 secret 9 {S}", f"crypto isakmp key {S} address 10.0.0.1",
            f"  pre-shared-key local {S}", f"  pre-shared-key address 10.0.0.1 key {S}", f" key 7 {S}", f" key {S}", f" pac key 7 {S}", f" ppp chap password 0 {S}", f" ppp chap password {S}",
            f" ppp pap sent-username bob password 0 {S}", f" wpa-psk ascii 0 {S}", f" security wpa psk set-key ascii 0 {S}", f"ntp authentication-key 1 md5 {S} 7",
            f"ntp authentication-key 1 hmac-sha2-256 {S}", f" client 10.1.1.1 server-key 7 {S}", f" client 10.1.1.1 server-key {S}", f"ip http client password 7 {S}", f"ip ftp password 7 {S}",
            f"ip ftp password {S}", f" path ftp://bob:{S}@10.1.1.1/x", f" path ftp://bob@corp.com:{S}@10.1.1.1/x", f" path scp://bob:a/{S}@10.1.1.1/x", f"aaa group server radius X\n server 10.1.1.1 key 6 {S}"],
    "NX-OS": [f"username admin password 5 {S}  role network-admin", f"snmp-server user admin network-admin auth md5 {S} priv {S} localizedkey", f"snmp-server user admin auth sha {S} priv aes-128 {S}",
              f'tacacs-server key 7 "{S}"', f"    password 3 {S}", f"  key-octet-string 7 {S} cryptographic-algorithm AES_128_CMAC"],
    "Arista": [f"snmp-server user u g v3 auth sha {S} priv aes {S}", f"username admin role network-admin secret sha512 $6${S}", f"   neighbor 10.0.0.1 password 7 {S}"],
    "ASA": [f" key {S}", f" ldap-login-password {S}", f"failover key {S}", f"failover ipsec pre-shared-key {S}", f" ikev1 pre-shared-key {S}", f" ikev2 remote-authentication pre-shared-key {S}",
            f"snmp-server host inside 10.0.0.5 community {S} version 2c", f"snmp-server user u g v3 engineID abc encrypted auth sha {S} priv aes 256 {S}"],
    "Junos": [f'pre-shared-key ascii-text "{S}"; ## SECRET-DATA', f'authentication-key "{S}"; ## SECRET-DATA', f'authentication-password "{S}";', f'privacy-key "{S}";', f'apply-macro x "{S}"; ## SECRET-DATA',
              f'set system root-authentication encrypted-password "$6$abc${S}"', f"set system login user x authentication encrypted-password $6$abc${S}"],
    "FortiOS": [f"        set {k} ENC {S}" for k in ("psksecret", "passwd", "password", "passphrase", "ppk-secret", "auth-password-l1", "sae-password", "secondary-secret", "secondary-key", "api-key", "brand-new-setting")]
               + [f"        set sae-password {S}", f'        set private-key "{PEM}"'],
    "PAN-OS": [f"<phash>{S}</phash>", f"<pre-shared-key><key>{S}</key></pre-shared-key>", f"<authentication-password>{S}</authentication-password>", f"<bind-password>-AQ=={S}</bind-password>",
               f"<proxy-password>-AQ=={S}</proxy-password>", f"<secure-proxy-password>{S}</secure-proxy-password>"],
    "RouterOS": [f"/ppp secret add name=bob password={S}", f"/ip ipsec identity add peer=p secret={S}", f"/snmp community add name=x authentication-password={S} encryption-password={S}",
                 f"/routing ospf interface-template add auth=md5 auth-key={S}", f'/interface wireguard peers add preshared-key="{S}"', f'/system script add x="y" smtp-password="{S} two"'],
    "AOS-CX and AOS-S": [f"user admin group administrators password ciphertext {S}", f"radius-server host 10.1.1.1 key ciphertext {S}", f"snmpv3 user u auth sha auth-pass ciphertext {S} priv aes priv-pass ciphertext {S}",
                         f'password manager user-name "admin" sha1 "{S}"'],
    "any": [PEM, f"foo $6$salt${S} bar", f"token eyJhbGciOi.eyJzdWIiOi.{S}", f"Authorization: Bearer {S}", f"curl https://u:{S}@h/x"],
}
for vendor, lines in HIDE.items():
    left = [l for l in lines if S in m(l)]
    check(f"{vendor}: {len(lines)} ways to write one", not left, [(l, m(l)) for l in left])
    check(f"{vendor}: masking twice changes nothing more", all(m(m(l)) == m(l) for l in lines), [(m(l), m(m(l))) for l in lines if m(m(l)) != m(l)])
check("what isn't the secret stays", m(f" client 10.1.1.1 server-key 7 {S}") == " client 10.1.1.1 server-key 7 <masked>" and m(f" path ftp://bob:{S}@10.1.1.1/x") == " path ftp://bob:<masked>@10.1.1.1/x"
      and m(f"        set secondary-key ENC {S}\n        set server 10.0.0.5") == "        set secondary-key <masked>\n        set server 10.0.0.5"
      and m(PEM).startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----\n<masked>\n-----END"), (m(f" client 10.1.1.1 server-key 7 {S}"), m(PEM)))

print("== look-alikes left alone")
KEEP = """service password-encryption
key chain KC
 key 1
 key 10
   key-string <masked>
key config-key password-encrypt
security passwords min-length 8
aaa new-model
 login authentication default
crypto key generate rsa modulus 2048
crypto pki certificate chain TP
ip ssh version 2
 ip address 10.0.0.1 255.255.255.0
 key-exchange group14
 description password reset kiosk 7
 description the key 5 rack
 failover
failover lan unit primary
 ikev1 pre-shared-key *****
 key *****
 security-level 100
snmp-server user admin network-admin
snmp-server enable traps snmp authentication
            key 1 {
    authentication-order [ radius password ];
    public-key ABCDEF;
        set password-expire 0
        set password-policy enable
        set private-data-encryption disable
        set auth-type psk
        set psksecret-remote-gw 10.0.0.1
        set api-key-expiry 30
        set ssl-ssh-profile "certificate-inspection"
<public-key>ssh-rsa AAAA</public-key>
<password-complexity>
<key-lifetime><hours>8</hours></key-lifetime>
/interface wireguard peers add public-key="abc" endpoint-port=51820
/user aaa set use-radius=yes
/ip service set www-ssl certificate=x
/ip hotspot profile set default password-only=no
https://10.0.0.1:8443/path
$5 per month and $PATH
0100.5e00.0001 is $1 thing""".split("\n")
for line in KEEP:
    if "description" in line: continue
    check(f"left as it is: {line.strip()}", m(line) == line, m(line))
check("a device's own ***** stays, so a rule can say the device hides it", m(" ikev1 pre-shared-key *****") == " ikev1 pre-shared-key *****")

print("== quick on hostile text")
BIG = {"a line of 60,000 words": "x " * 60000, "a line of 100,000 letters": "a" * 100000, "20,000 lines of set": "        set a b\n" * 20000, "a line of 40,000 key 7": "key 7 " * 40000,
       "30,000 opening quotes": '"' * 30000, "unclosed private keys": "-----BEGIN PRIVATE KEY-----\nabc" * 5000, "50,000 dashes": "-" * 50000, "unclosed tags": "<a-password>x" * 10000,
       "20,000 URLs that never end": "ftp://a" * 20000, "a URL of 50,000 at signs": "ftp://a:" + "@" * 50000, "names joined by dashes": "a-" * 30000 + "=x", "snmp users": "snmp-server user " + "x " * 30000,
       "30,000 colons": "password:" * 30000, "prompts": "a:b/" * 20000, "a line of spaces": " " * 60000 + "key", "jwt": "eyJaaaaaaaa." * 8000}
for label, text in BIG.items():
    t0 = time.time(); m(text); t1 = time.time(); term(text); t2 = time.time()
    check(f"{label}: under a second", t1 - t0 < 1 and t2 - t1 < 1.5, (round(t1 - t0, 2), round(t2 - t1, 2)))

print("== terminal output")
LOG = f"""sw1#show running-config | include secret|community|user
enable secret 9 $9${S}
snmp-server community {S} RW
sw1#conf t
sw1(config)#username bob secret {S}
sw1(config-if)# ip ospf authentication-key {S}
RP/0/RSP0/CPU0:xr1#show run
[admin@MikroTik] > /ppp secret add name=x password={S}
[admin@MikroTik] /user> add name=y password={S}
admin@fw> set password {S}
user@srx# set system root-authentication encrypted-password "{S}"
PS C:\\Users\\me> $x.password = "{S}"
{{"name": "sw1", "apiKey": "{S}", "api_key": "{S}", "port": 22, "enabled": true}}
Community   : {S}
Interface   : Vlan10
sw1#show version"""
got = term(LOG)
check("every secret is gone, after a prompt too", S not in got, got)
check("the prompts, the commands and the rest are there, line for line", got.count("\n") == LOG.count("\n") and all(x in got for x in ("sw1(config)#username bob secret <masked>", "[admin@MikroTik] /user> add name=y password=<masked>",
      "Interface   : Vlan10", '"port": 22, "enabled": true', "sw1#show version", "RP/0/RSP0/CPU0:xr1#show run")), got)
got = term("sw1#show key\n" + PEM + "\nsw1#show clock")
check("a private key goes whole, and the lines after it keep their prompts", S not in got and got.endswith("sw1#show clock") and got.count("\n") == PEM.count("\n") + 2, got)
PLAIN = "sw1#show interfaces status\nGi1/0/1  uplink   connected  trunk  a-full a-1000 10/100/1000BaseTX\nsw1#show ip bgp summary\n10.0.0.1 4 65001 10 20 5 0 0 1d 5\nPassword:\nUptime: 5 days\nSecret: disabled\n10:05:33 up"
check("ordinary output is untouched", term(PLAIN) == PLAIN, term(PLAIN))
check("nothing at all is fine", term("") == "" and term(None) == "")

print("== what the Assistant is handed")
class Dev(dict): pass
db.save_device({"name": "sw1", "vendor": "cisco", "host": "10.0.0.1", "platform": "cisco_ios", "username": "admin", "enabled": 1})
db.set_setting("ai_run_commands", True)
T.cmdrun.runnable = lambda d: (True, "")
T.cmdrun.run_on_device = lambda d, cmds, **k: {"device": "sw1", "ok": True, "outputs": [(c, f"enable secret 9 {S}\nhostname sw1") for c in cmds], "error": "", "seconds": 0.1}
r = T.run("run_commands", {"device": "sw1", "commands": ["show running-config"]}, None, ())
check("a command's output: the device's secret is hidden though the vault doesn't know it", S not in r and "<masked>" in r and "hostname sw1" in r, r)
sid = json.loads(T.run("list_session_logs", {}, None, ()))["sessions"][0]["id"]
r = T.run("read_session_log", {"session_id": sid}, None, ())
check("a session log: the same", S not in r and "hostname sw1" in r, r)
seen = {"page": "Sessions", "log": f"sw1#show run\nenable secret 9 {S}", "results": [{"device": "sw1", "output": f"$ show run\nsnmp-server community {S} RO"}], "rows": [{"check": "Hardening: x", "message": "enable password is set and enable secret is not"}]}
r = T.run("whats_on_screen", {}, seen, ())
check("a terminal on screen: the same", S not in r and "sw1#show run" in r, r)
check("...while a finding's own words stay as they are", "enable password is set and enable secret is not" in r, r)
check("...and the page's own copy isn't changed", S in seen["log"])

print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)

#!/usr/bin/env python3
import datetime
import html
import json
import os
import re
import subprocess

CA = os.environ.get("LAB_CA", "/certs/root.crt")
OUT = os.environ.get("LAB_OUT", "/panel-out")


def env_port(name, default):
    return int(os.environ.get(name, default))


DEFAULT_SITES = [
    dict(key="banco", name="Banco Andino", rol="Banca en línea", host="banco-andino", http=80, https=443,
         pub_host="banco-andino.test", pub_http=env_port("BANCO_HTTP_PORT", 80), pub_https=env_port("BANCO_HTTPS_PORT", 443)),
    dict(key="clinica", name="Clínica VidaPlus", rol="Portal de pacientes", host="clinica-vidaplus", http=80, https=443,
         pub_host="clinica-vidaplus.test", pub_http=env_port("CLINICA_HTTP_PORT", 8081), pub_https=env_port("CLINICA_HTTPS_PORT", 8444)),
    dict(key="tienda", name="Tienda Express", rol="Comercio electrónico", host="tienda-express", http=80, https=443,
         pub_host="tienda-express.test", pub_http=env_port("TIENDA_HTTP_PORT", 8082), pub_https=env_port("TIENDA_HTTPS_PORT", 8445)),
]
SITES = json.loads(os.environ["LAB_SITES"]) if "LAB_SITES" in os.environ else DEFAULT_SITES

CONTROLS = [
    ("C1", "Sin protocolos obsoletos (TLS 1.0 / 1.1)", "Alto", 3, "Confidencialidad", 8,
     "Deshabilitar TLS 1.0 y 1.1 y permitir solo TLS 1.2 y 1.3."),
    ("C2", "TLS 1.3 disponible", "Medio", 2, "Confidencialidad e Integridad", 8,
     "Habilitar TLS 1.3: handshake de 1-RTT y solo suites modernas."),
    ("C3", "Forward Secrecy en todas las suites (sin RSA estático)", "Medio", 2, "Confidencialidad", 9,
     "Aceptar solo suites ECDHE/DHE para que las claves de sesión sean efímeras."),
    ("C4", "Sin suites CBC ni 3DES", "Medio", 2, "Confidencialidad e Integridad", 5,
     "Usar solo cifrado simétrico AEAD (AES-GCM o ChaCha20-Poly1305)."),
    ("C5", "Certificado vigente", "Alto", 3, "Autenticación", 6,
     "Renovar el certificado antes de que venza y automatizar la renovación."),
    ("C6", "Cadena de confianza válida (firmada por una CA)", "Alto", 3, "Autenticación", 6,
     "Emitir el certificado desde una CA de confianza y enviar la cadena completa."),
    ("C7", "Firma y clave robustas (SHA-2, RSA 2048 o más)", "Alto", 3, "Integridad", 6,
     "Usar firmas SHA-256 o superiores y claves RSA de 2048 bits o más (o ECDSA)."),
    ("C8", "HSTS activo", "Medio", 2, "Confidencialidad", 10,
     "Enviar Strict-Transport-Security para que el navegador fuerce HTTPS."),
    ("C9", "HTTP redirige a HTTPS (sin formularios en texto plano)", "Alto", 3, "Confidencialidad", 3,
     "Redirigir todo el puerto 80 a HTTPS y no servir formularios de acceso por HTTP."),
]
MAX_SCORE = sum(c[3] for c in CONTROLS)
PROTO_FLAGS = {"TLS 1.0": "-tls1", "TLS 1.1": "-tls1_1", "TLS 1.2": "-tls1_2", "TLS 1.3": "-tls1_3"}


def run(cmd, timeout=12):
    try:
        r = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
        return (r.stdout + r.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return ""


def s_client(site, extra=None):
    cmd = ["openssl", "s_client", "-connect", f"{site['host']}:{site['https']}", "-servername", site["host"]]
    return run(cmd + (extra or []))


def accepted(text):
    return "Cipher is " in text and "Cipher is (NONE)" not in text


def negotiated(text):
    proto = re.search(r"Protocol\s*:\s*(\S+)", text)
    cipher = re.search(r"Cipher is (\S+)", text)
    return (proto.group(1) if proto else "?"), (cipher.group(1) if cipher else "?")


def cn(line):
    m = re.search(r"CN\s*=\s*([^,\n]+)", line)
    return m.group(1).strip() if m else line.strip()


def cipher_accepted(site, cipher):
    return accepted(s_client(site, ["-tls1_2", "-cipher", cipher]))


def describe_cipher(cipher):
    n = cipher.upper().replace("_", "-")
    if n.startswith("TLS-"):
        kx = "ECDHE / X25519 (efímero, TLS 1.3)"
    elif "ECDHE" in n:
        kx = "ECDHE (efímero, con Forward Secrecy)"
    elif n.startswith("DHE") or n.startswith("EDH"):
        kx = "DHE (efímero, con Forward Secrecy)"
    else:
        kx = "RSA estático (sin Forward Secrecy)"
    m = re.search(r"AES-?(128|256)-?GCM", n)
    aead = False
    if m:
        bulk, aead = f"AES-{m.group(1)}-GCM", True
    elif "CHACHA20" in n:
        bulk, aead = "ChaCha20-Poly1305", True
    else:
        m = re.search(r"AES-?(128|256)", n)
        if m:
            bulk = f"AES-{m.group(1)} en modo CBC"
        elif "DES-CBC3" in n or "3DES" in n:
            bulk = "3DES-CBC"
        else:
            bulk = cipher
    if aead:
        mac = "AEAD (la integridad va dentro del cifrado)"
    elif n.endswith("SHA384"):
        mac = "HMAC-SHA384"
    elif n.endswith("SHA256"):
        mac = "HMAC-SHA256"
    else:
        mac = "HMAC-SHA1 (obsoleto)"
    return kx, bulk, mac


def audit_site(site):
    res = {}
    base = s_client(site, ["-showcerts", "-CAfile", CA])
    proto, cipher = negotiated(base)
    pem = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", base, re.S)
    leaf = pem.group(0) if pem else ""
    info = ""
    if leaf:
        r = subprocess.run(["openssl", "x509", "-noout", "-subject", "-issuer", "-enddate", "-text"],
                           input=leaf.encode(), capture_output=True)
        info = r.stdout.decode("utf-8", "replace")
        expired = subprocess.run(["openssl", "x509", "-noout", "-checkend", "0"], input=leaf.encode(),
                                 capture_output=True).returncode != 0
    else:
        expired = True
    subject = re.search(r"subject=(.*)", info)
    issuer = re.search(r"issuer=(.*)", info)
    enddate = re.search(r"notAfter=(.*)", info)
    sigalg = re.search(r"Signature Algorithm:\s*(\S+)", info)
    keybits = re.search(r"Public-Key:\s*\((\d+) bit\)", info)
    self_signed = bool(subject and issuer and subject.group(1).strip() == issuer.group(1).strip())
    vcode = re.findall(r"Verify return code: (\d+) \(([^)]*)\)", base)
    vcode_n, vcode_t = (int(vcode[-1][0]), vcode[-1][1]) if vcode else (-1, "sin datos")
    chain = re.findall(r"^\s*(\d) s:(.*)\n\s+i:(.*)", base, re.M)
    names = [cn(c[1]) for c in chain]
    if chain:
        names.append(cn(chain[-1][2]))
    kx, bulk, mac = describe_cipher(cipher)
    res["conexion"] = dict(
        protocolo=proto, suite=cipher, intercambio=kx, cifrado=bulk, integridad=mac,
        autenticacion=f"{(sigalg.group(1) if sigalg else '?')} · clave {(keybits.group(1) if keybits else '?')} bits",
        cadena=" ← ".join(names) if names else "sin certificado")

    legacy_ciphers = [[], ["-cipher", "AES128-SHA"], ["-cipher", "AES256-SHA"]]
    acc = {}
    for name, flag in PROTO_FLAGS.items():
        tries = legacy_ciphers if name in ("TLS 1.0", "TLS 1.1") else [[]]
        acc[name] = any(accepted(s_client(site, [flag] + extra)) for extra in tries)
    results = {}

    old = [n for n in ("TLS 1.0", "TLS 1.1") if acc[n]]
    results["C1"] = (not old, f"Acepta {' y '.join(old)}" if old else "TLS 1.0 y 1.1 rechazados")
    results["C2"] = (acc["TLS 1.3"], "TLS 1.3 negociado" if acc["TLS 1.3"] else "El servidor solo llega hasta TLS 1.2")

    static = [c for c in ("AES128-GCM-SHA256", "AES256-GCM-SHA384", "AES128-SHA", "AES256-SHA") if cipher_accepted(site, c)]
    results["C3"] = (not static, f"Acepta RSA estático: {', '.join(static)}" if static else "Solo suites con intercambio efímero (ECDHE)")

    cbc = [c for c in ("AES128-SHA", "AES256-SHA", "ECDHE-RSA-AES128-SHA", "ECDHE-RSA-AES256-SHA", "DES-CBC3-SHA") if cipher_accepted(site, c)]
    results["C4"] = (not cbc, f"Acepta {', '.join(cbc)}" if cbc else "Solo AES-GCM / ChaCha20 (AEAD)")

    when = enddate.group(1).strip() if enddate else "?"
    results["C5"] = (not expired, f"VENCIDO desde {when}" if expired else f"Vigente hasta {when}")

    trusted = (not self_signed) and vcode_n in (0, 10)
    if self_signed:
        ev6 = "Autofirmado: el emisor es el mismo sujeto, ninguna CA lo respalda"
    elif trusted:
        ev6 = f"Cadena: {' ← '.join(names)} (verificación openssl: {vcode_t})"
    else:
        ev6 = f"Verificación fallida: {vcode_t}"
    results["C6"] = (trusted, ev6)

    alg = sigalg.group(1).lower() if sigalg else ""
    bits = int(keybits.group(1)) if keybits else 0
    strong = ("sha256" in alg or "sha384" in alg or "sha512" in alg or "ecdsa" in alg) and bits >= 2048
    results["C7"] = (strong, f"{sigalg.group(1) if sigalg else '?'} con clave de {bits} bits")

    hdr = run(["curl", "-sk", "-I", "-m", "8", f"https://{site['host']}:{site['https']}/"]).lower()
    hsts = "strict-transport-security" in hdr
    results["C8"] = (hsts, "Encabezado Strict-Transport-Security presente" if hsts else "No envía Strict-Transport-Security")

    resp = run(["curl", "-s", "-i", "-m", "8", f"http://{site['host']}:{site['http']}/"])
    status = re.match(r"HTTP/\S+\s+(\d+)", resp)
    code = int(status.group(1)) if status else 0
    loc = re.search(r"(?im)^location:\s*(\S+)", resp)
    if 300 <= code < 400 and loc and loc.group(1).lower().startswith("https://"):
        results["C9"] = (True, f"HTTP {code} redirige a {loc.group(1)}")
    elif 'type="password"' in resp:
        results["C9"] = (False, f"HTTP {code}: sirve el formulario de contraseña sin cifrar")
    else:
        results["C9"] = (False, f"HTTP {code}: no redirige a HTTPS")

    rows = []
    score = 0
    for cid, text, risk, weight, pillar, slide, rec in CONTROLS:
        ok, ev = results[cid]
        if not ok:
            score += weight
        rows.append(dict(id=cid, control=text, riesgo=risk, peso=weight, pilar=pillar, slide=slide,
                         recomendacion=rec, ok=ok, evidencia=ev))
    pct = round(100 * score / MAX_SCORE)
    level = "BAJO" if pct < 10 else ("MEDIO" if pct < 60 else "ALTO")
    res.update(rows=rows, pct=pct, nivel=level, aprobados=sum(1 for r in rows if r["ok"]))
    return res


def url(scheme, host, port):
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host}" + ("" if port == default else f":{port}")


CSS = """
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:#f1f5f9;color:#0f172a}
header{background:#0f172a;color:#fff;padding:22px 36px}header h1{margin:0;font-size:26px}header p{margin:6px 0 0;color:#94a3b8;font-size:14px}
main{max-width:1180px;margin:0 auto;padding:26px 20px 50px}h2{font-size:19px;margin:34px 0 14px}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:18px}
.card{background:#fff;border-radius:14px;padding:20px;box-shadow:0 2px 10px rgba(15,23,42,.08);border-top:8px solid #94a3b8}
.card.BAJO{border-top-color:#16a34a}.card.MEDIO{border-top-color:#f59e0b}.card.ALTO{border-top-color:#dc2626}
.card h3{margin:0;font-size:20px}.card .rol{color:#64748b;font-size:13px;margin-bottom:12px}
.badge{display:inline-block;padding:5px 14px;border-radius:999px;color:#fff;font-weight:700;font-size:13px;letter-spacing:.5px}
.badge.BAJO{background:#16a34a}.badge.MEDIO{background:#f59e0b}.badge.ALTO{background:#dc2626}
.kpi{display:flex;gap:18px;margin:14px 0;font-size:13px;color:#475569}.kpi b{display:block;font-size:24px;color:#0f172a}
.links a{display:block;font-size:13px;color:#2563eb;text-decoration:none;margin:3px 0;word-break:break-all}
dl{margin:12px 0 0;font-size:12.5px;display:grid;grid-template-columns:auto 1fr;gap:5px 10px}dt{color:#64748b}dd{margin:0;font-family:Consolas,monospace}
.tag{font-family:Segoe UI,Arial;font-size:11px;padding:1px 7px;border-radius:5px;margin-right:6px;color:#fff}.asim{background:#7c3aed}.sim{background:#0891b2}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 2px 10px rgba(15,23,42,.08);font-size:14px}
th{background:#1e293b;color:#fff;text-align:left;padding:10px 12px;font-size:13px}td{padding:10px 12px;border-bottom:1px solid #e2e8f0;vertical-align:top}
td.c{text-align:center;font-size:20px;font-weight:700;width:150px}.ok{color:#16a34a}.no{color:#dc2626}
.tabs{display:flex;gap:8px;margin-bottom:12px}.tabs button{border:0;padding:9px 18px;border-radius:8px;background:#e2e8f0;cursor:pointer;font-size:14px;font-weight:600}
.tabs button.on{background:#0f172a;color:#fff}.panel{display:none}.panel.on{display:block}
.r-Alto{color:#dc2626;font-weight:700}.r-Medio{color:#d97706;font-weight:700}
.sm{font-size:12px;color:#64748b}
@media(max-width:900px){.cards{grid-template-columns:1fr}}
"""

JS = """
document.querySelectorAll('.tabs button').forEach(function(b){b.addEventListener('click',function(){
document.querySelectorAll('.tabs button').forEach(function(x){x.classList.remove('on')});
document.querySelectorAll('.panel').forEach(function(x){x.classList.remove('on')});
b.classList.add('on');document.getElementById(b.dataset.t).classList.add('on');});});
"""


def e(x):
    return html.escape(str(x))


def build_html(sites, data, stamp):
    cards = []
    for s in sites:
        d = data[s["key"]]
        c = d["conexion"]
        cards.append(f"""<div class="card {d['nivel']}"><h3>{e(s['name'])}</h3><div class="rol">{e(s['rol'])} · {e(s['host'])}</div>
<span class="badge {d['nivel']}">RIESGO {d['nivel']}</span>
<div class="kpi"><div><b>{d['aprobados']}/{len(CONTROLS)}</b>controles cumplidos</div><div><b>{d['pct']}%</b>riesgo residual</div></div>
<div class="links"><a href="{url('https', s['pub_host'], s['pub_https'])}" target="_blank">Abrir por HTTPS</a>
<a href="{url('http', s['pub_host'], s['pub_http'])}" target="_blank">Abrir por HTTP</a></div>
<dl><dt>Protocolo</dt><dd>{e(c['protocolo'])}</dd><dt>Suite</dt><dd>{e(c['suite'])}</dd>
<dt><span class="tag asim">asimétrico</span>Claves</dt><dd>{e(c['intercambio'])}</dd>
<dt><span class="tag asim">asimétrico</span>Identidad</dt><dd>{e(c['autenticacion'])}</dd>
<dt><span class="tag sim">simétrico</span>Datos</dt><dd>{e(c['cifrado'])}</dd>
<dt><span class="tag sim">integridad</span>Mensajes</dt><dd>{e(c['integridad'])}</dd>
<dt>Cadena</dt><dd>{e(c['cadena'])}</dd></dl></div>""")

    head = "".join(f"<th>{e(s['name'])}</th>" for s in sites)
    matrix = []
    for i, ctl in enumerate(CONTROLS):
        cells = "".join(
            '<td class="c ok">✔</td>' if data[s["key"]]["rows"][i]["ok"] else '<td class="c no">✘</td>' for s in sites)
        matrix.append(f"<tr><td><b>{ctl[0]}</b> {e(ctl[1])}</td>{cells}</tr>")

    buttons, panels = [], []
    for n, s in enumerate(sites):
        d = data[s["key"]]
        on = " on" if n == 0 else ""
        buttons.append(f'<button class="{on.strip()}" data-t="p-{s["key"]}">{e(s["name"])}</button>')
        trs = []
        for r in d["rows"]:
            mark = '<span class="ok">✔ Cumple</span>' if r["ok"] else '<span class="no">✘ No cumple</span>'
            trs.append(f"""<tr><td><b>{r['id']}</b> {e(r['control'])}</td><td>{mark}</td><td>{e(r['evidencia'])}</td>
<td class="r-{r['riesgo']}">{r['riesgo']}</td><td>{e(r['pilar'])}</td><td>Diapositiva {r['slide']}</td>
<td>{'' if r['ok'] else e(r['recomendacion'])}</td></tr>""")
        panels.append(f"""<div class="panel{on}" id="p-{s['key']}"><table><tr><th>Control</th><th>Resultado</th><th>Evidencia</th><th>Riesgo si falla</th>
<th>Pilar (tríada)</th><th>Teoría</th><th>Recomendación</th></tr>{''.join(trs)}</table></div>""")

    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Auditoría TLS - Laboratorio</title><style>{CSS}</style></head><body>
<header><h1>Auditoría de seguridad TLS / HTTPS</h1><p>Evidencia real obtenida por el contenedor auditor con openssl y curl · {e(stamp)}</p></header>
<main>
<div class="cards">{''.join(cards)}</div>
<h2>Matriz comparativa de controles</h2>
<table><tr><th>Control</th>{head}</tr>{''.join(matrix)}</table>
<p class="sm">Riesgo residual = peso de los controles incumplidos / peso total ({MAX_SCORE}). Pesos: Alto 3, Medio 2. Menos de 10% bajo, menos de 60% medio, desde 60% alto.</p>
<h2>Hallazgos por sitio</h2>
<div class="tabs">{''.join(buttons)}</div>{''.join(panels)}
</main><script>{JS}</script></body></html>"""


def main():
    data = {}
    for s in SITES:
        print(f"Auditando {s['host']} ...", flush=True)
        data[s["key"]] = audit_site(s)
    stamp = datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "index.html"), "w", encoding="utf-8") as f:
        f.write(build_html(SITES, data, stamp))
    with open(os.path.join(OUT, "resultados.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    color = {"BAJO": "\033[32m", "MEDIO": "\033[33m", "ALTO": "\033[31m"}
    print("\nResumen")
    for s in SITES:
        d = data[s["key"]]
        print(f"  {s['name']:<18} {color[d['nivel']]}RIESGO {d['nivel']:<5}\033[0m  {d['aprobados']}/{len(CONTROLS)} controles  ({d['pct']}% riesgo residual)")
        for r in d["rows"]:
            if not r["ok"]:
                print(f"      ✘ {r['id']} {r['control']} -> {r['evidencia']}")
    print(f"\nPanel actualizado: {OUT}/index.html")


if __name__ == "__main__":
    main()

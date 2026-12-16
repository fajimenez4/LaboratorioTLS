import os

TEMPLATE = """<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;font-family:Segoe UI,Arial,sans-serif;background:{bg};color:#1b2430}}
header{{background:{main};color:#fff;padding:18px 32px;display:flex;align-items:center;gap:14px}}
header .logo{{font-size:30px}}header h1{{margin:0;font-size:22px}}header small{{opacity:.85}}
main{{max-width:980px;margin:28px auto;padding:0 20px;display:grid;grid-template-columns:1.1fr 1fr;gap:24px}}
.card{{background:#fff;border-radius:14px;padding:24px;box-shadow:0 2px 12px rgba(0,0,0,.08)}}
h2{{margin:0 0 14px;font-size:18px;color:{main}}}
label{{display:block;font-size:13px;margin:12px 0 4px;color:#4a5568}}
input{{width:100%;padding:11px;border:1px solid #cbd5e0;border-radius:8px;font-size:15px}}
button{{margin-top:18px;width:100%;padding:12px;border:0;border-radius:8px;background:{main};color:#fff;font-size:16px;cursor:pointer}}
.conn{{border-left:6px solid #a0aec0}}.conn dl{{margin:0;display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:14px}}
.conn dt{{color:#4a5568}}.conn dd{{margin:0;font-family:Consolas,monospace;word-break:break-all}}
.tag{{display:inline-block;padding:4px 10px;border-radius:999px;font-size:13px;font-weight:600;margin-bottom:12px}}
.ok{{background:#c6f6d5;color:#22543d}}.bad{{background:#fed7d7;color:#742a2a}}.warn{{background:#feebc8;color:#7b341e}}
.note{{font-size:13px;color:#4a5568;margin-top:14px;line-height:1.5}}
a{{color:{main}}}footer{{text-align:center;font-size:12px;color:#718096;padding:20px}}
@media(max-width:760px){{main{{grid-template-columns:1fr}}}}
</style></head><body>
<header><div class="logo">{icon}</div><div><h1>{name}</h1><small>{tagline}</small></div></header>
<main>
{content}
<section class="card conn"><h2>Tu conexión (datos reales del servidor)</h2>
<!--# if expr="$ssl_protocol = /^TLSv1\\.[23]/" --><span class="tag ok">Protocolo vigente</span><!--# endif -->
<!--# if expr="$ssl_protocol = TLSv1" --><span class="tag bad">Protocolo obsoleto</span><!--# endif -->
<!--# if expr="$ssl_protocol = TLSv1.1" --><span class="tag bad">Protocolo obsoleto</span><!--# endif -->
<!--# if expr="$ssl_protocol" --><!--# else --><span class="tag bad">Sin cifrar (HTTP)</span><!--# endif -->
<dl><dt>Protocolo</dt><dd><!--# echo var="ssl_protocol" default="ninguno: texto plano" --></dd>
<dt>Suite negociada</dt><dd><!--# echo var="ssl_cipher" default="ninguna" --></dd>
<dt>Esquema</dt><dd><!--# echo var="scheme" --></dd></dl>
<p class="note">{note}</p></section>
</main>
<footer>Sitio ficticio para el laboratorio de SSL/TLS/HTTPS. Panel de auditoría: <a href="http://localhost:8000">localhost:8000</a></footer>
</body></html>
"""

LOGIN = """<section class="card"><h2>{login_title}</h2>
<form method="post" action="/login">
<label>Usuario</label><input name="usuario" value="ana.perez" autocomplete="off">
<label>Contraseña</label><input name="clave" type="password" value="Secreta123" autocomplete="off">
<button type="submit">{button}</button></form>
<p class="note">{hint}</p></section>"""

WELCOME = """<section class="card"><h2>{welcome_title}</h2>
<p>{welcome_text}</p><p><a href="/">Cerrar sesión</a></p></section>"""

SITES = {
    "banco": dict(
        title="Banco Andino - Banca en línea", name="Banco Andino", icon="🏦", main="#0b4f8a", bg="#eef3f8",
        tagline="Banca en línea segura", login_title="Ingreso a Banca en línea", button="Ingresar",
        hint="Usuario y contraseña de demostración precargados.",
        welcome_title="Bienvenida, Ana Pérez", welcome_text="Saldo disponible: $4.250,00. Sesión protegida.",
        note="Si ves un candado y protocolo TLSv1.3, el canal está cifrado de extremo a extremo."),
    "clinica": dict(
        title="Clínica VidaPlus - Portal de pacientes", name="Clínica VidaPlus", icon="🏥", main="#0f766e", bg="#ecf6f5",
        tagline="Portal de pacientes", login_title="Acceso a tus citas y resultados", button="Entrar",
        hint="Prueba esta misma página por HTTP y por HTTPS y compara el panel de la derecha.",
        welcome_title="Hola, Ana Pérez", welcome_text="Próxima cita: jueves 10:30 con Medicina General. Resultados de laboratorio disponibles.",
        note="Tener candado no significa que la configuración sea buena: revisa el panel de auditoría."),
    "tienda": dict(
        title="Tienda Express - Compras en línea", name="Tienda Express", icon="🛒", main="#c2410c", bg="#fbf1ea",
        tagline="Todo llega mañana", login_title="Ingresa para pagar tu pedido", button="Iniciar sesión y pagar",
        hint="Carrito: 2 artículos, total $86,40.",
        welcome_title="Pedido listo para pagar", welcome_text="Tarjeta terminada en 4242. Total $86,40.",
        note="Esta tienda acepta protocolos y suites obsoletas y su certificado está vencido."),
}

for key, d in SITES.items():
    out = os.path.join(os.path.dirname(__file__), key, "html")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "index.html"), "w", encoding="utf-8") as f:
        f.write(TEMPLATE.format(content=LOGIN.format(**d), **d))
    with open(os.path.join(out, "bienvenido.html"), "w", encoding="utf-8") as f:
        f.write(TEMPLATE.format(content=WELCOME.format(**d), **d))
print("ok")

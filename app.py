import os
import json
import hashlib
import datetime as dt
import base64
from functools import wraps
from urllib.parse import urlencode

import pandas as pd
import requests
from flask import Flask, request, jsonify, render_template, redirect, session, send_file
from dotenv import load_dotenv

load_dotenv()

APP_DIR = os.path.dirname(__file__)
TOKENS_FILE = os.getenv("TOKENS_FILE", os.path.join(APP_DIR, "tokens.json"))
LICENSE_FILE = os.getenv("LICENSE_FILE", os.path.join(APP_DIR, "licenses.json"))

SECRET_KEY = os.getenv("SECRET_KEY", "change-this-secret")
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@aca-aol.id").strip().lower()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123")

AO_PROJECT_SAVE_PATH = os.getenv("AO_PROJECT_SAVE_PATH", "/api/project/bulk-save.do")
AO_SCOPE = os.getenv("AO_SCOPE", "project_save")
MAX_IMPORT_PROJECTS = int(os.getenv("MAX_IMPORT_PROJECTS", "1000"))
ACCURATE_BATCH_SIZE = 100
AO_CLIENT_ID = os.getenv("AO_CLIENT_ID", "")
AO_CLIENT_SECRET = os.getenv("AO_CLIENT_SECRET", "")
AO_REDIRECT_URI = os.getenv("AO_REDIRECT_URI", "")

OAUTH_AUTHORIZE_URL = "https://account.accurate.id/oauth/authorize"
OAUTH_TOKEN_URL = "https://account.accurate.id/oauth/token"
ACCOUNT_DB_LIST_URL = "https://account.accurate.id/api/db-list.do"
ACCOUNT_OPEN_DB_URL = "https://account.accurate.id/api/open-db.do"

PROJECT_COLUMNS = ["NAME", "NO", "DESCRIPTION", "STARTDATE", "FINISHDATE", "BRANCHID", "SUSPENDED", "ID"]

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY


def sha256(text):
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def _ensure_parent(path):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)


def load_json(path, default):
    try:
        if not os.path.exists(path):
            return default
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, value):
    _ensure_parent(path)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(value, f, indent=2, ensure_ascii=False)


def default_licenses():
    return [{
        "email": "demo@aca-aol.id",
        "password_sha256": sha256("1234"),
        "active": True,
        "expires": None,
        "customer_name": "Demo User",
        "max_databases": 5,
        "allowed_databases": [],
    }]


def load_licenses():
    return load_json(LICENSE_FILE, default_licenses())


def save_licenses(value):
    save_json(LICENSE_FILE, value)


def normalize_license(lic):
    lic = dict(lic or {})
    try:
        lic["max_databases"] = max(1, int(lic.get("max_databases") or 5))
    except Exception:
        lic["max_databases"] = 5
    if not isinstance(lic.get("allowed_databases"), list):
        lic["allowed_databases"] = []
    return lic


def get_license(email):
    email = (email or "").strip().lower()
    for lic in load_licenses():
        if str(lic.get("email", "")).strip().lower() == email:
            return normalize_license(lic)
    return None


def license_valid(email, password):
    lic = get_license(email)
    if not lic:
        return False, "Email tidak terdaftar", None
    if not lic.get("active"):
        return False, "Akun tidak aktif", None
    if lic.get("expires"):
        try:
            exp = dt.datetime.fromisoformat(str(lic["expires"]) + "T23:59:59")
            if dt.datetime.now() > exp:
                return False, "Akun expired", None
        except Exception:
            return False, "Format expiry lisensi tidak valid", None
    if sha256(password) != lic.get("password_sha256"):
        return False, "Password salah", None
    return True, "OK", lic


def user_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_email"):
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper


def user_api_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_email"):
            return jsonify({"ok": False, "message": "Unauthorized"}), 401
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect("/admin/login")
        return fn(*args, **kwargs)
    return wrapper


def admin_api_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return jsonify({"ok": False, "message": "Admin unauthorized"}), 401
        return fn(*args, **kwargs)
    return wrapper


def load_token_store():
    data = load_json(TOKENS_FILE, {})
    return data if isinstance(data, dict) else {}


def get_tokens(email=None):
    email = (email or session.get("user_email") or "").strip().lower()
    return dict(load_token_store().get(email) or {})


def save_tokens(tokens, email=None):
    email = (email or session.get("user_email") or "").strip().lower()
    if not email:
        raise ValueError("User session tidak ditemukan")
    store = load_token_store()
    store[email] = tokens
    save_json(TOKENS_FILE, store)


def clear_tokens(email=None):
    email = (email or session.get("user_email") or "").strip().lower()
    store = load_token_store()
    store.pop(email, None)
    save_json(TOKENS_FILE, store)


def refresh_access_token(force=False):
    tokens = get_tokens()
    refresh_token = (tokens.get("refresh_token") or "").strip()
    if not refresh_token:
        return tokens

    if not force:
        expires_at = tokens.get("expires_at")
        if expires_at:
            try:
                exp = dt.datetime.fromisoformat(expires_at)
                if dt.datetime.now() < exp - dt.timedelta(minutes=2):
                    return tokens
            except Exception:
                pass

    if not AO_CLIENT_ID or not AO_CLIENT_SECRET:
        return tokens

    basic = base64.b64encode(f"{AO_CLIENT_ID}:{AO_CLIENT_SECRET}".encode()).decode()
    r = requests.post(
        OAUTH_TOKEN_URL,
        headers={"Authorization": f"Basic {basic}"},
        data={"grant_type": "refresh_token", "refresh_token": refresh_token},
        timeout=60,
    )
    if not r.ok:
        return tokens

    j = r.json()
    expires_in = int(j.get("expires_in") or 3600)
    tokens.update({
        "access_token": j.get("access_token"),
        "refresh_token": j.get("refresh_token") or refresh_token,
        "expires_at": (dt.datetime.now() + dt.timedelta(seconds=expires_in)).isoformat(),
        "updated_at": dt.datetime.now().isoformat(),
    })
    save_tokens(tokens)
    return tokens


def unwrap_api_data(payload):
    if isinstance(payload, dict) and "d" in payload:
        return payload.get("d")
    return payload


def parse_date(value):
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    if isinstance(value, pd.Timestamp):
        return value.to_pydatetime().strftime("%d/%m/%Y")
    if isinstance(value, (dt.datetime, dt.date)):
        return value.strftime("%d/%m/%Y")
    s = str(value).strip()
    if not s:
        return None
    for fmt in ("%d/%m/%Y", "%Y-%m-%d", "%d-%m-%Y", "%d.%m.%Y", "%m/%d/%Y"):
        try:
            return dt.datetime.strptime(s, fmt).strftime("%d/%m/%Y")
        except ValueError:
            pass
    try:
        return pd.to_datetime(s, dayfirst=True, errors="raise").strftime("%d/%m/%Y")
    except Exception:
        raise ValueError(f"Tanggal tidak valid: {value}")


def parse_int(value, field):
    if value is None or (isinstance(value, float) and pd.isna(value)) or str(value).strip() == "":
        return None
    try:
        number = float(value)
    except Exception:
        raise ValueError(f"{field} harus berupa angka bulat")
    if not number.is_integer():
        raise ValueError(f"{field} harus berupa angka bulat")
    return int(number)


def parse_bool(value):
    if value is None or (isinstance(value, float) and pd.isna(value)) or str(value).strip() == "":
        return None
    if isinstance(value, bool):
        return value
    s = str(value).strip().lower()
    if s in ("true", "1", "yes", "ya", "y"):
        return True
    if s in ("false", "0", "no", "tidak", "n"):
        return False
    raise ValueError(f"SUSPENDED harus TRUE atau FALSE, bukan: {value}")


def build_projects(file_storage):
    df = pd.read_excel(file_storage, dtype=object)
    df.columns = [str(c).strip().upper() for c in df.columns]
    missing = [c for c in ["NAME"] if c not in df.columns]
    if missing:
        raise ValueError("Kolom wajib tidak ditemukan: " + ", ".join(missing))

    projects = []
    errors = []
    for idx, row in df.iterrows():
        excel_row = idx + 2
        name = "" if pd.isna(row.get("NAME")) else str(row.get("NAME") or "").strip()
        if not name:
            # ignore fully empty rows, but flag partially filled rows
            other_values = [row.get(c) for c in PROJECT_COLUMNS[1:] if c in df.columns]
            if all(v is None or (isinstance(v, float) and pd.isna(v)) or str(v).strip() == "" for v in other_values):
                continue
            errors.append(f"Baris {excel_row}: NAME wajib")
            continue

        try:
            p = {"name": name}
            no = "" if pd.isna(row.get("NO")) else str(row.get("NO") or "").strip()
            desc = "" if pd.isna(row.get("DESCRIPTION")) else str(row.get("DESCRIPTION") or "").strip()
            start = parse_date(row.get("STARTDATE")) if "STARTDATE" in df.columns else None
            finish = parse_date(row.get("FINISHDATE")) if "FINISHDATE" in df.columns else None
            branch_id = parse_int(row.get("BRANCHID"), "BRANCHID") if "BRANCHID" in df.columns else None
            suspended = parse_bool(row.get("SUSPENDED")) if "SUSPENDED" in df.columns else None
            project_id = parse_int(row.get("ID"), "ID") if "ID" in df.columns else None

            if start and finish:
                sd = dt.datetime.strptime(start, "%d/%m/%Y")
                fd = dt.datetime.strptime(finish, "%d/%m/%Y")
                if fd < sd:
                    raise ValueError("FINISHDATE tidak boleh lebih awal dari STARTDATE")

            if no:
                p["no"] = no
            if desc:
                p["description"] = desc
            if start:
                p["startDate"] = start
            if finish:
                p["finishDate"] = finish
            if branch_id is not None:
                p["branchId"] = branch_id
            if suspended is not None:
                p["suspended"] = suspended
            if project_id is not None:
                p["id"] = project_id
            projects.append(p)
        except Exception as exc:
            errors.append(f"Baris {excel_row}: {exc}")

    if errors:
        raise ValueError("\n".join(errors[:30]))
    if not projects:
        raise ValueError("Tidak ada data Project yang bisa diproses")
    if len(projects) > MAX_IMPORT_PROJECTS:
        raise ValueError(
            f"Maksimal {MAX_IMPORT_PROJECTS:,} Project per sekali upload/import. "
            f"File ini berisi {len(projects):,} Project."
        )
    return projects


def projects_to_form(projects):
    form = {}
    for i, p in enumerate(projects):
        for key, value in p.items():
            if isinstance(value, bool):
                value = str(value).lower()
            form[f"data[{i}].{key}"] = value
    return form


def reopen_db():
    tokens = refresh_access_token()
    db_id = str(tokens.get("db_id") or "").strip()
    if not db_id:
        raise RuntimeError("Database Accurate belum dipilih")
    access = str(tokens.get("access_token") or "").strip()
    if not access:
        raise RuntimeError("Belum Connect Accurate")

    headers = {"Authorization": f"Bearer {access}"}
    r = requests.get(ACCOUNT_OPEN_DB_URL, headers=headers, params={"id": db_id}, timeout=60)
    if r.status_code == 401:
        tokens = refresh_access_token(force=True)
        access = str(tokens.get("access_token") or "").strip()
        headers = {"Authorization": f"Bearer {access}"}
        r = requests.get(ACCOUNT_OPEN_DB_URL, headers=headers, params={"id": db_id}, timeout=60)
    if not r.ok:
        try:
            detail = r.json()
        except Exception:
            detail = r.text
        raise RuntimeError(f"open-db gagal (HTTP {r.status_code}): {detail}")
    j = r.json()
    tokens["host"] = j.get("host")
    tokens["x_session_id"] = j.get("session")
    tokens["updated_at"] = dt.datetime.now().isoformat()
    save_tokens(tokens)
    return tokens


def accurate_post(path, form):
    tokens = refresh_access_token()
    if not tokens.get("host") or not tokens.get("x_session_id"):
        tokens = reopen_db()
    access = str(tokens.get("access_token") or "").strip()
    host = str(tokens.get("host") or "").strip()
    x_session = str(tokens.get("x_session_id") or "").strip()
    if not access or not host or not x_session:
        raise RuntimeError("OAuth belum lengkap. Connect Accurate dan pilih database dulu.")

    url = f"{host.rstrip('/')}/accurate{path}"
    headers = {
        "Authorization": f"Bearer {access}",
        "X-Session-ID": x_session,
        "Accept": "application/json",
    }
    r = requests.post(url, headers=headers, data=form, timeout=120)
    body = r.text or ""
    invalid_session = any(x in body.lower() for x in ["data session key tidak tepat", "session key tidak tepat", "invalid session"])
    if r.status_code == 401:
        refresh_access_token(force=True)
        tokens = reopen_db()
        headers["Authorization"] = f"Bearer {tokens.get('access_token')}"
        headers["X-Session-ID"] = str(tokens.get("x_session_id") or "")
        url = f"{str(tokens.get('host')).rstrip('/')}/accurate{path}"
        r = requests.post(url, headers=headers, data=form, timeout=120)
    elif invalid_session:
        tokens = reopen_db()
        headers["Authorization"] = f"Bearer {tokens.get('access_token')}"
        headers["X-Session-ID"] = str(tokens.get("x_session_id") or "")
        url = f"{str(tokens.get('host')).rstrip('/')}/accurate{path}"
        r = requests.post(url, headers=headers, data=form, timeout=120)
    return r, url


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        ok, message, _ = license_valid(email, password)
        if ok:
            session["user_email"] = email
            return redirect("/")
        return render_template("login.html", error=message)
    if session.get("user_email"):
        return redirect("/")
    return render_template("login.html")


@app.get("/logout")
def logout():
    session.pop("user_email", None)
    return redirect("/login")


@app.get("/")
@user_required
def index():
    email = session.get("user_email")
    lic = get_license(email)
    tokens = get_tokens(email)
    return render_template("index.html", email=email, license=lic, tokens=tokens)


@app.get("/oauth/start")
@user_required
def oauth_start():
    if not AO_CLIENT_ID or not AO_REDIRECT_URI or not AO_SCOPE:
        return "AO_CLIENT_ID / AO_REDIRECT_URI / AO_SCOPE belum lengkap", 500
    url = OAUTH_AUTHORIZE_URL + "?" + urlencode({
        "client_id": AO_CLIENT_ID,
        "response_type": "code",
        "redirect_uri": AO_REDIRECT_URI,
        "scope": AO_SCOPE,
    })
    return redirect(url)


@app.get("/oauth/callback")
@user_required
def oauth_callback():
    code = (request.args.get("code") or "").strip()
    if not code:
        return "OAuth code tidak ditemukan", 400
    if not AO_CLIENT_ID or not AO_CLIENT_SECRET or not AO_REDIRECT_URI:
        return "OAuth environment belum lengkap", 500
    basic = base64.b64encode(f"{AO_CLIENT_ID}:{AO_CLIENT_SECRET}".encode()).decode()
    r = requests.post(
        OAUTH_TOKEN_URL,
        headers={"Authorization": f"Basic {basic}"},
        data={"code": code, "grant_type": "authorization_code", "redirect_uri": AO_REDIRECT_URI},
        timeout=60,
    )
    try:
        j = r.json()
    except Exception:
        j = {"raw": r.text}
    if not r.ok:
        return jsonify({"ok": False, "message": "Gagal tukar OAuth code", "response": j}), r.status_code
    expires_in = int(j.get("expires_in") or 3600)
    save_tokens({
        "access_token": j.get("access_token"),
        "refresh_token": j.get("refresh_token"),
        "scope": j.get("scope"),
        "token_type": j.get("token_type"),
        "expires_at": (dt.datetime.now() + dt.timedelta(seconds=expires_in)).isoformat(),
        "updated_at": dt.datetime.now().isoformat(),
    })
    return redirect("/")


@app.post("/api/ao-logout")
@user_api_required
def api_ao_logout():
    clear_tokens()
    return jsonify({"ok": True})


@app.get("/api/db-list")
@user_api_required
def api_db_list():
    tokens = refresh_access_token()
    access = str(tokens.get("access_token") or "").strip()
    if not access:
        return jsonify({"ok": False, "message": "Belum Connect Accurate"}), 401
    r = requests.get(ACCOUNT_DB_LIST_URL, headers={"Authorization": f"Bearer {access}"}, timeout=60)
    if r.status_code == 401:
        tokens = refresh_access_token(force=True)
        access = str(tokens.get("access_token") or "").strip()
        r = requests.get(ACCOUNT_DB_LIST_URL, headers={"Authorization": f"Bearer {access}"}, timeout=60)
    try:
        j = r.json()
    except Exception:
        j = {"raw": r.text}
    if not r.ok:
        return jsonify({"ok": False, "message": f"db-list gagal (HTTP {r.status_code})", "response": j}), r.status_code
    return jsonify({"ok": True, "response": j})


@app.post("/api/open-db")
@user_api_required
def api_open_db():
    body = request.get_json(silent=True) or {}
    db_id = str(body.get("id") or "").strip()
    db_alias = str(body.get("alias") or "").strip()
    if not db_id:
        return jsonify({"ok": False, "message": "Database ID kosong"}), 400

    email = session.get("user_email")
    licenses = load_licenses()
    user_license = next((x for x in licenses if str(x.get("email", "")).strip().lower() == email), None)
    if not user_license:
        return jsonify({"ok": False, "message": "User tidak ditemukan"}), 401
    user_license = normalize_license(user_license)
    allowed = user_license.setdefault("allowed_databases", [])
    already = any(str(x.get("id")) == db_id for x in allowed)
    if not already and len(allowed) >= int(user_license.get("max_databases") or 5):
        return jsonify({"ok": False, "message": "Kuota database lisensi penuh"}), 403

    tokens = refresh_access_token()
    access = str(tokens.get("access_token") or "").strip()
    if not access:
        return jsonify({"ok": False, "message": "Belum Connect Accurate"}), 401
    headers = {"Authorization": f"Bearer {access}"}
    r = requests.get(ACCOUNT_OPEN_DB_URL, headers=headers, params={"id": db_id}, timeout=60)
    if r.status_code == 401:
        tokens = refresh_access_token(force=True)
        access = str(tokens.get("access_token") or "").strip()
        r = requests.get(ACCOUNT_OPEN_DB_URL, headers={"Authorization": f"Bearer {access}"}, params={"id": db_id}, timeout=60)
    try:
        j = r.json()
    except Exception:
        j = {"raw": r.text}
    if not r.ok:
        detail = j.get("d") if isinstance(j, dict) and j.get("d") is not None else j
        return jsonify({
            "ok": False,
            "message": f"open-db gagal (HTTP {r.status_code})",
            "status": r.status_code,
            "response": j,
            "detail": detail,
            "db_id": db_id,
        }), r.status_code

    tokens.update({
        "db_id": db_id,
        "db_alias": db_alias or j.get("alias") or f"Database {db_id}",
        "host": j.get("host"),
        "x_session_id": j.get("session"),
        "updated_at": dt.datetime.now().isoformat(),
    })
    save_tokens(tokens)

    if not already:
        allowed.append({"id": db_id, "alias": db_alias or j.get("alias") or f"Database {db_id}", "registered_at": dt.datetime.now().isoformat()})
        save_licenses(licenses)
    return jsonify({"ok": True, "message": "Database berhasil digunakan", "db": {"id": db_id, "alias": tokens.get("db_alias")}})


@app.get("/download-template")
@app.get("/api/template")
@user_required
def download_template():
    path = os.path.join(APP_DIR, "template-project-accurate-online.xlsx")
    return send_file(path, as_attachment=True, download_name="template-project-accurate-online.xlsx")


@app.post("/api/build-project")
@user_api_required
def api_build_project():
    f = request.files.get("file")
    if not f:
        return jsonify({"ok": False, "message": "File Excel wajib dipilih"}), 400
    try:
        projects = build_projects(f)
        preview = projects[:20]
        return jsonify({"ok": True, "count": len(projects), "max_import": MAX_IMPORT_PROJECTS, "batch_size": ACCURATE_BATCH_SIZE, "batch_count": (len(projects) + ACCURATE_BATCH_SIZE - 1) // ACCURATE_BATCH_SIZE, "preview": preview})
    except Exception as exc:
        return jsonify({"ok": False, "message": str(exc)}), 400


@app.post("/api/import-project")
@user_api_required
def api_import_project():
    f = request.files.get("file")
    if not f:
        return jsonify({"ok": False, "message": "File Excel wajib dipilih"}), 400
    try:
        projects = build_projects(f)
        results = []
        success_count = 0
        failed_count = 0
        for start in range(0, len(projects), ACCURATE_BATCH_SIZE):
            chunk = projects[start:start + ACCURATE_BATCH_SIZE]
            form = projects_to_form(chunk)
            r, url = accurate_post(AO_PROJECT_SAVE_PATH, form)
            try:
                body = r.json()
            except Exception:
                body = {"raw": r.text}

            chunk_ok = r.ok and (not isinstance(body, dict) or body.get("s") is not False)
            if isinstance(body, dict) and "s" in body:
                chunk_ok = r.ok and body.get("s") is True

            if chunk_ok:
                success_count += len(chunk)
            else:
                failed_count += len(chunk)
            results.append({
                "batch": start // ACCURATE_BATCH_SIZE + 1,
                "from": start + 1,
                "to": start + len(chunk),
                "ok": chunk_ok,
                "status": r.status_code,
                "response": body,
                "url": url,
            })
            if not chunk_ok:
                break
        response_payload = {
            "ok": failed_count == 0,
            "total": len(projects),
            "success": success_count,
            "failed": failed_count,
            "results": results,
        }
        if failed_count:
            failed_batch = next((x for x in results if not x.get("ok")), None)
            response_payload["message"] = "Accurate menolak data pada salah satu batch"
            if failed_batch:
                response_payload["failed_batch"] = failed_batch.get("batch")
                response_payload["accurate_status"] = failed_batch.get("status")
                response_payload["accurate_response"] = failed_batch.get("response")
        return jsonify(response_payload)
    except Exception as exc:
        return jsonify({"ok": False, "message": str(exc)}), 400


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        if email == ADMIN_EMAIL and password == ADMIN_PASSWORD:
            session["admin_logged_in"] = True
            session["admin_email"] = email
            return redirect("/admin")
        return render_template("admin_login.html", error="Email atau password admin salah")
    return render_template("admin_login.html")


@app.get("/admin/logout")
def admin_logout():
    session.pop("admin_logged_in", None)
    session.pop("admin_email", None)
    return redirect("/admin/login")


@app.get("/admin")
@admin_required
def admin_dashboard():
    return render_template("admin.html", admin_email=session.get("admin_email"))


@app.get("/api/admin/licenses")
@admin_api_required
def admin_list_licenses():
    items = []
    for lic in load_licenses():
        n = normalize_license(lic)
        items.append({
            "email": n.get("email"),
            "customer_name": n.get("customer_name"),
            "active": bool(n.get("active")),
            "expires": n.get("expires"),
            "max_databases": n.get("max_databases"),
            "allowed_databases": n.get("allowed_databases", []),
        })
    return jsonify({"ok": True, "licenses": items})


@app.post("/api/admin/licenses")
@admin_api_required
def admin_save_license():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    if not email:
        return jsonify({"ok": False, "message": "Email wajib"}), 400
    licenses = load_licenses()
    lic = next((x for x in licenses if str(x.get("email", "")).strip().lower() == email), None)
    is_new = lic is None
    if is_new:
        lic = {"email": email, "allowed_databases": []}
        licenses.append(lic)
    lic["customer_name"] = (data.get("customer_name") or email).strip()
    lic["active"] = bool(data.get("active", True))
    lic["expires"] = data.get("expires") or None
    try:
        lic["max_databases"] = max(1, int(data.get("max_databases") or 5))
    except Exception:
        return jsonify({"ok": False, "message": "Kuota database harus angka"}), 400
    password = str(data.get("password") or "")
    if password:
        lic["password_sha256"] = sha256(password)
    elif is_new:
        return jsonify({"ok": False, "message": "Password wajib untuk user baru"}), 400
    save_licenses(licenses)
    return jsonify({"ok": True, "message": "Lisensi tersimpan"})


@app.post("/api/admin/licenses/reset-databases")
@admin_api_required
def admin_reset_databases():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    licenses = load_licenses()
    lic = next((x for x in licenses if str(x.get("email", "")).strip().lower() == email), None)
    if not lic:
        return jsonify({"ok": False, "message": "User tidak ditemukan"}), 404
    lic["allowed_databases"] = []
    save_licenses(licenses)
    return jsonify({"ok": True, "message": "Database user berhasil di-reset"})


@app.delete("/api/admin/licenses")
@admin_api_required
def admin_delete_license():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    licenses = load_licenses()
    newer = [x for x in licenses if str(x.get("email", "")).strip().lower() != email]
    if len(newer) == len(licenses):
        return jsonify({"ok": False, "message": "User tidak ditemukan"}), 404
    save_licenses(newer)
    return jsonify({"ok": True, "message": "User dihapus"})


@app.get("/health")
def health():
    return jsonify({"ok": True, "module": "project", "scope": AO_SCOPE})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8080")))

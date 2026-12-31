import os
import sys

# Ensure backend/ is on the path so `models` can be imported on Vercel
base_dir = os.path.dirname(os.path.abspath(__file__))
if base_dir not in sys.path:
    sys.path.insert(0, base_dir)

from flask import Flask, render_template, request, jsonify, redirect, session, url_for, send_file, Response
import base64
import hashlib
import math
import io
import json
import re
import zipfile
import secrets
import threading
import time
from decimal import Decimal
from flask_migrate import Migrate
from datetime import date, datetime, timedelta, timezone
from sqlalchemy import func
import sqlalchemy as sa
from werkzeug.datastructures import FileStorage
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from device_auth import issue_token, read_token, matches_token

# Heavy imports deferred to first use (cold-start optimization — none of these
# are needed to serve /share-target, /sw.js or page renders):
#   bs4 (+lxml/soupsieve) — HTML parsing, used only by the item-import routes
#   smtplib + email.mime  — used only by the superadmin reset-code email
from importlib import import_module as _import_module
_bs4 = None
def _get_bs4():
    global _bs4
    if _bs4 is None:
        _bs4 = _import_module('bs4')
    return _bs4
def _get_smtplib():
    return _import_module('smtplib')
def _get_mime_text():
    return _import_module('email.mime.text')
def _get_mime_multipart():
    return _import_module('email.mime.multipart')

project_dir = os.path.dirname(base_dir)  # billing_system/
load_dotenv(os.path.join(project_dir, '.env'))

# Support both local (project_dir/frontend) and Vercel (base_dir/frontend) layouts
_frontend = os.path.join(project_dir, 'frontend')
if not os.path.isdir(_frontend):
    _frontend = os.path.join(base_dir, 'frontend')

app = Flask(__name__,
    template_folder=os.path.join(_frontend, 'templates'),
    static_folder=os.path.join(_frontend, 'static'),
    static_url_path='/static'
)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
_secret = os.environ.get('SECRET_KEY', '')
if not _secret:
    import secrets as _secrets
    _secret = _secrets.token_hex(32)
app.secret_key = _secret
app.config['SESSION_COOKIE_SAMESITE'] = 'Strict'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('SESSION_COOKIE_SECURE', 'false').lower() == 'true'
app.config['PERMANENT_SESSION_LIFETIME'] = 3600  # 60 minutes; explicit logout clears the session immediately

# Database — must be set via DATABASE_URL environment variable
_db_url = os.environ.get('DATABASE_URL', '')
if not _db_url:
    raise RuntimeError('DATABASE_URL environment variable is not set')
# SQLAlchemy requires postgresql:// not postgres://
if _db_url.startswith('postgres://'):
    _db_url = _db_url.replace('postgres://', 'postgresql://', 1)
app.config['SQLALCHEMY_DATABASE_URI'] = _db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
# Serverless-safe pool config: pre-ping drops stale connections, recycle prevents timeouts
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
    'pool_pre_ping': True,
    'pool_recycle': 300,
    'pool_size': 5,
    'max_overflow': 2,
    'connect_args': {'connect_timeout': 10},
}
from models import db, Settings, Category, Item, Customer, Invoice, InvoiceLine, Supplier, Purchase, PurchaseLine, User, GuestLimit, UserItemDiscount, UserItemOverride, PasswordResetRequest, UserIPLog, SystemConfig, CustomerPayment, SupplierPayment, MobileSyncOperation, WhatsAppAgent, WhatsAppConversation, WhatsAppDraft, WhatsAppPartyNumber
db.init_app(app)
migrate = Migrate(app, db)

# Public APK metadata + download proxy. Keeps GitHub/repository URLs out of the browser.
ANDROID_APK_VERSION = '1.18'
ANDROID_APK_VERSION_CODE = 19

@app.route('/api/android/latest')
def android_latest():
    response = jsonify({
        'version': ANDROID_APK_VERSION,
        'version_code': ANDROID_APK_VERSION_CODE,
        'download_url': f'/download/android?v={ANDROID_APK_VERSION_CODE}',
    })
    # The installed APK checks this endpoint directly; never let a CDN or
    # WebView cache an older version number after a release is published.
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    return response

@app.route('/download/android')
def download_android_apk():
    import urllib.request
    upstream = 'https://github.com/jashanlal25/billmate/releases/download/native-latest/BillMate-Native.apk'
    try:
        req = urllib.request.Request(upstream, headers={'User-Agent': 'BillMate-APK-Downloader'})
        resp = urllib.request.urlopen(req, timeout=30)
        data = resp.read()
        return Response(data, status=200, headers={
            'Content-Type': 'application/vnd.android.package-archive',
            'Content-Disposition': 'attachment; filename="BillMate.apk"',
            'Content-Length': str(len(data)),
            'Cache-Control': 'public, max-age=300',
            'X-Content-Type-Options': 'nosniff',
        })
    except Exception:
        return 'APK is temporarily unavailable. Please try again shortly.', 503


@app.route('/api/invoice/pdf', methods=['POST'])
def invoice_pdf():
    """Server Share-PDF renderer mirroring buildInvoicePrintHtml()."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_RIGHT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, KeepTogether

    data=request.get_json(silent=True) or {}
    inv=data.get('invoice') or {}; lines=inv.get('lines') or []
    if not inv or not lines: return jsonify({'error':'Invoice data is required'}),400
    def n(v):
        try:return float(v or 0)
        except:return 0.0
    def m(v): return f"Rs.{n(v):.2f}"
    def p(v,d='—'):
        s=str(v or '').strip(); return s if s else d

    accent=colors.HexColor('#4f46e5'); dark=colors.HexColor('#1a1a2e')
    gray=colors.HexColor('#555555'); light=colors.HexColor('#ececec')
    buf=io.BytesIO(); number=p(inv.get('invoice_number'),'invoice')
    doc=SimpleDocTemplate(buf,pagesize=A4,leftMargin=10*mm,rightMargin=10*mm,topMargin=8*mm,bottomMargin=10*mm)
    ss=getSampleStyleSheet()
    shop=ParagraphStyle('shop',parent=ss['Normal'],fontName='Helvetica-Bold',fontSize=19,leading=22,textColor=accent,alignment=TA_CENTER)
    info=ParagraphStyle('info',parent=ss['Normal'],fontSize=8.5,leading=12,textColor=gray,alignment=TA_CENTER)
    body=ParagraphStyle('body',parent=ss['Normal'],fontSize=8.5,leading=11,textColor=dark)
    bodyb=ParagraphStyle('bodyb',parent=body,fontName='Helvetica-Bold')
    tiny=ParagraphStyle('tiny',parent=body,fontSize=6.5,leading=8,textColor=colors.HexColor('#888888'))
    th=ParagraphStyle('th',parent=tiny,fontName='Helvetica-Bold',textColor=accent)
    th_center=ParagraphStyle('th_center',parent=th,alignment=TA_CENTER)
    th_right=ParagraphStyle('th_right',parent=th,alignment=TA_RIGHT)
    story=[]

    shop_name=p(data.get('shop_name'),'Your Shop'); phone=p(data.get('shop_phone'),'') if data.get('show_phone',True) else ''
    address=p(data.get('shop_address'),''); ntn=p(data.get('shop_ntn'),'')
    story.append(Paragraph(shop_name,shop))
    shop_bits=[x for x in [address, ('Tel: '+phone if phone else ''), ('NTN: '+ntn if ntn else '')] if x]
    if shop_bits: story.append(Paragraph(' &nbsp; · &nbsp; '.join(shop_bits),info))
    story += [Spacer(1,3*mm),HRFlowable(width='100%',thickness=2.2,color=accent),Spacer(1,4*mm)]

    cust=[
      [Paragraph('BILL TO',tiny),''],
      [Paragraph('Customer Name',bodyb),Paragraph(p(inv.get('customer_name'),'Walk-in Customer'),bodyb)],
      [Paragraph('Phone No',bodyb),Paragraph(p(inv.get('customer_phone') or inv.get('customer_phone_snap') or inv.get('customer_whatsapp')),body)],
      [Paragraph('Address',bodyb),Paragraph(p(inv.get('customer_address')),body)]
    ]
    ct=Table(cust,colWidths=[34*mm,60*mm],rowHeights=[4*mm,6*mm,6*mm,6*mm])
    ct.setStyle(TableStyle([('VALIGN',(0,0),(-1,-1),'MIDDLE'),('LEFTPADDING',(0,0),(-1,-1),0),('RIGHTPADDING',(0,0),(-1,-1),2),('TOPPADDING',(0,0),(-1,-1),0),('BOTTOMPADDING',(0,0),(-1,-1),0)]))
    status=str(inv.get('status') or '').lower()
    status_label={'posted':'INVOICED','cancelled':'CANCELLED','draft':'DRAFT'}.get(status,status.upper() or 'DRAFT')
    status_border=colors.HexColor('#16a34a' if status=='posted' else '#dc2626' if status=='cancelled' else '#d97706')
    status_bg=colors.HexColor('#f0fdf4' if status=='posted' else '#fef2f2' if status=='cancelled' else '#fefce8')
    status_fg=colors.HexColor('#166534' if status=='posted' else '#991b1b' if status=='cancelled' else '#854d0e')
    boxdata=[
      [Paragraph('INVOICE #',tiny),Paragraph('DATE',tiny)],
      [Paragraph(number,bodyb),Paragraph(p(inv.get('invoice_date'),''),bodyb)],
      [Paragraph('TIME',tiny),Paragraph('STATUS',tiny)],
      [Paragraph(p(data.get('invoice_time'),''),bodyb),Paragraph(status_label,ParagraphStyle('st',parent=bodyb,textColor=status_fg))]
    ]
    mt=Table(boxdata,colWidths=[25*mm,25*mm],rowHeights=[4*mm,7*mm,4*mm,7*mm])
    mt.setStyle(TableStyle([
      ('ALIGN',(0,0),(-1,-1),'CENTER'),('VALIGN',(0,0),(-1,-1),'MIDDLE'),
      ('BOX',(0,0),(0,1),1,colors.HexColor('#dddddd')),('BOX',(1,0),(1,1),1,colors.HexColor('#dddddd')),
      ('BOX',(0,2),(0,3),1,colors.HexColor('#dddddd')),('BOX',(1,2),(1,3),1,status_border),('BACKGROUND',(1,2),(1,3),status_bg),
      ('LEFTPADDING',(0,0),(-1,-1),3),('RIGHTPADDING',(0,0),(-1,-1),3)
    ]))
    head=Table([[ct,mt]],colWidths=[124*mm,50*mm])
    head.setStyle(TableStyle([('VALIGN',(0,0),(-1,-1),'TOP'),('LEFTPADDING',(0,0),(-1,-1),0),('RIGHTPADDING',(0,0),(-1,-1),0)]))
    story += [head,Spacer(1,5*mm)]

    rows=[[Paragraph('#',th_center),Paragraph('ITEM DESCRIPTION',th),Paragraph('QTY',th_center),Paragraph('DISC%',th_center),Paragraph('RATE (TP)',th_right),Paragraph('TAX/UNIT',th_right),Paragraph('NET AMOUNT',th_right)]]
    for i,l in enumerate(sorted(lines, key=lambda line: str(line.get('item_name') or '').strip().casefold()),1):
        desc=f"<b>{p(l.get('item_name'),'')}</b>"
        if l.get('bonus_text'): desc+=f"<br/><font color='#16a34a' size='6.5'><b>{p(l.get('bonus_text'),'')}</b></font>"
        if data.get('show_rate_source') and l.get('rate_source'): desc+=f"<br/><font color='#888888' size='6'>by {p(l.get('rate_source'),'')}</font>"
        if data.get('show_vendor') and l.get('vendor'): desc+=f"<br/><font color='#6366f1' size='6'><b>{p(l.get('vendor'),'')}</b></font>"
        disc=n(l.get('discount_pct'))
        qty=n(l.get('qty')); line_total=n(l.get('line_net'))+qty*n(l.get('tax_pct'))
        tax=n(l.get('tax_pct'))
        rows.append([str(i),Paragraph(desc,body),f"{qty:.2f}".rstrip('0').rstrip('.'),f"{disc:.1f}%" if disc else '—',m(l.get('tp')),m(tax) if tax else '—',m(line_total)])
    it=Table(rows,colWidths=[9*mm,58*mm,16*mm,18*mm,27*mm,23*mm,33*mm],repeatRows=1)
    ts=[('TEXTCOLOR',(0,0),(-1,0),accent),('LINEBELOW',(0,0),(-1,0),1.6,accent),('FONTSIZE',(0,0),(-1,-1),8),
        ('VALIGN',(0,0),(-1,-1),'MIDDLE'),('ALIGN',(0,0),(0,-1),'CENTER'),('ALIGN',(2,0),(2,-1),'CENTER'),
        ('ALIGN',(3,0),(3,-1),'CENTER'),('ALIGN',(4,0),(4,-1),'RIGHT'),('ALIGN',(5,0),(5,-1),'RIGHT'),
        ('ALIGN',(6,0),(6,-1),'RIGHT'),('LINEBELOW',(0,1),(-1,-1),.35,light),
        ('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5)]
    it.setStyle(TableStyle(ts)); story += [it,Spacer(1,5*mm)]

    totals=[]
    if data.get('show_tax_breakdown') is True:
        totals.extend([['Subtotal',m(inv.get('subtotal'))],['Tax',m(inv.get('tax_amount'))]])
    if n(inv.get('discount_amount'))>0: totals.append(['Discount','- '+m(inv.get('discount_amount'))])
    totals.append(['Total Bill (incl. tax)',m(inv.get('total'))]); total_idx=len(totals)-1
    if data.get('show_previous_balance') and n(inv.get('previous_balance')) and inv.get('customer_id'):
        totals += [['Previous Balance',m(inv.get('previous_balance'))],['Grand Total',m(n(inv.get('previous_balance'))+n(inv.get('total')))]]
    tt=Table(totals,colWidths=[42*mm,33*mm],hAlign='RIGHT')
    sty=[('ALIGN',(1,0),(1,-1),'RIGHT'),('TEXTCOLOR',(0,0),(-1,-1),gray),('FONTSIZE',(0,0),(-1,-1),8.5),
         ('TOPPADDING',(0,0),(-1,-1),4),('BOTTOMPADDING',(0,0),(-1,-1),4),
         ('LINEABOVE',(0,total_idx),(-1,total_idx),1.5,accent),('FONTNAME',(0,total_idx),(-1,total_idx),'Helvetica-Bold'),('TEXTCOLOR',(0,total_idx),(-1,total_idx),accent)]
    if len(totals)>total_idx+2:
        sty += [('TEXTCOLOR',(0,total_idx+1),(-1,total_idx+1),colors.HexColor('#92400e')),
                ('LINEABOVE',(0,-1),(-1,-1),1.5,accent),('FONTNAME',(0,-1),(-1,-1),'Helvetica-Bold'),('TEXTCOLOR',(0,-1),(-1,-1),accent)]
    tt.setStyle(TableStyle(sty))
    footer=shop_name + ((' · '+phone) if phone else '') + ' · Thank you for your business!'
    story.append(KeepTogether([tt,Spacer(1,10*mm),HRFlowable(width='100%',thickness=.5,color=colors.HexColor('#cccccc'),dash=(2,2)),Spacer(1,3*mm),Paragraph(footer,ParagraphStyle('foot',parent=tiny,alignment=TA_CENTER))]))
    doc.build(story); buf.seek(0)
    return send_file(buf,mimetype='application/pdf',as_attachment=True,download_name=f"{re.sub(r'[^A-Za-z0-9._-]+','_',number)}.pdf")

# ── PWA / Web Share Target ────────────────────────────────────────────────────
# Share Target accepts inventory HTML plus Demand Search text/PDF files.
SHARE_TARGET_MAX_BYTES = 8 * 1024 * 1024
SHARE_TARGET_ALLOWED_EXT = {'.htm', '.html', '.txt', '.pdf'}

@app.route('/sw.js')
def serve_sw():
    """Serve the service worker from the root so its scope is '/' (must cover /items and /share-target)."""
    from flask import send_from_directory
    static_folder = os.path.join(_frontend, 'static')
    resp = send_from_directory(static_folder, 'sw.js', mimetype='application/javascript')
    resp.headers['Cache-Control'] = 'no-cache'
    return resp

@app.route('/share-target', methods=['GET'])
def share_target_get():
    if request.args.get('native') == '1' and re.search(r'\bBillMateNative/', request.user_agent.string):
        response = app.make_response(render_template('share_bridge.html', payload={'ok': True, 'native': True}))
        response.headers['Cache-Control'] = 'no-store'
        return response
    # Browsers occasionally GET the action URL; open Demand Search.
    return redirect('/demand-search')

@app.route('/share-target', methods=['POST'])
def share_target_post():
    """Web Share Target receiver (Android share sheet → BillMate).

    Same-request browser transfer: the uploaded file is read, validated and
    echoed back base64-embedded in a small bridge page. The browser stores it
    in IndexedDB and chooses the requested destination. Nothing is written to server
    storage (serverless-safe: no /tmp between requests). The actual import
    still goes through the fully-authenticated /api/items/import endpoint.
    """
    from flask import render_template
    _t = {'start': time.perf_counter()} if os.environ.get('BILLMATE_SHARE_TIMING') == '1' else None

    f = request.files.get('shared_file')
    if _t: _t['files'] = time.perf_counter()
    if not f or not f.filename:
        return render_template('share_bridge.html', payload={'ok': False, 'error': 'No file was shared with BillMate.'})
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in SHARE_TARGET_ALLOWED_EXT:
        return render_template('share_bridge.html', payload={'ok': False, 'error': 'Only .htm, .html, .txt, or .pdf files can be shared.'})
    data = f.read()
    if _t: _t['read'] = time.perf_counter()
    if not data:
        return render_template('share_bridge.html', payload={'ok': False, 'error': 'The shared file is empty.'})
    if len(data) > SHARE_TARGET_MAX_BYTES:
        return render_template('share_bridge.html', payload={'ok': False, 'error': 'File too large (max 8 MB).'})
    b64 = base64.b64encode(data).decode('ascii')
    if _t: _t['b64'] = time.perf_counter()
    resp = render_template('share_bridge.html', payload={
        'ok': True,
        'filename': os.path.basename(f.filename)[:200],
        'type': f.mimetype or 'text/html',
        'data': b64,
    })
    if _t:
        _t['render'] = time.perf_counter()
        print(f"[billmate-share-timing] /share-target bytes={len(data)} "
              f"files={(_t['files']-_t['start'])*1000:.1f}ms "
              f"read={(_t['read']-_t['files'])*1000:.1f}ms "
              f"b64={(_t['b64']-_t['read'])*1000:.1f}ms "
              f"render={(_t['render']-_t['b64'])*1000:.1f}ms "
              f"total={(_t['render']-_t['start'])*1000:.1f}ms", flush=True)
    return resp

# ── Auth helpers ───────────────────────────────────────────────────────────────

GUEST_ALLOWED_PREFIXES = ['/billing', '/api/invoices', '/api/items',
                           '/api/settings', '/api/guest/', '/static']

def get_client_ip():
    # On Vercel, X-Vercel-Forwarded-For is set by the edge and cannot be spoofed by clients.
    # Fall back to the rightmost entry in X-Forwarded-For (last untrusted hop),
    # then to remote_addr. Taking the rightmost prevents header injection attacks.
    vercel_ip = request.headers.get('X-Vercel-Forwarded-For', '').strip()
    if vercel_ip:
        return vercel_ip.split(',')[-1].strip()
    xff = request.headers.get('X-Forwarded-For', '').strip()
    if xff:
        return xff.split(',')[-1].strip()
    return request.remote_addr

# ── IP logging ──────────────────────────────────────────────────────────────────
# In-memory cache: (user_id, ip, date_str) → already written to DB this day.
# Avoids a DB hit on every request; resets on app restart (harmless — just
# re-writes last_seen_at for the first request after restart).
_ip_log_cache: set = set()
_reset_attempts = {'count': 0, 'locked_until': None}  # superadmin forgot-password rate limit

# Per-IP login rate limiting (in-memory; resets on restart — intentional for serverless)
_login_attempts: dict = {}  # ip -> {'count': int, 'locked_until': datetime|None}
_DUMMY_HASH = generate_password_hash('__dummy_never_matches__')  # for constant-time checks

def _login_rate_check(ip: str, max_attempts: int = 10, lockout_min: int = 15):
    """Returns (allowed: bool, wait_seconds: int)."""
    now = datetime.utcnow()
    rec = _login_attempts.get(ip, {'count': 0, 'locked_until': None})
    if rec['locked_until']:
        if now < rec['locked_until']:
            return False, int((rec['locked_until'] - now).total_seconds())
        rec = {'count': 0, 'locked_until': None}
        _login_attempts[ip] = rec
    return True, 0

def _login_rate_fail(ip: str, max_attempts: int = 10, lockout_min: int = 15):
    now = datetime.utcnow()
    rec = _login_attempts.get(ip, {'count': 0, 'locked_until': None})
    if not rec['locked_until']:
        rec['count'] += 1
        if rec['count'] >= max_attempts:
            rec['locked_until'] = now + timedelta(minutes=lockout_min)
    _login_attempts[ip] = rec

def _login_rate_clear(ip: str):
    _login_attempts.pop(ip, None)

def _log_user_ip(uid: int, username: str, ip: str):
    today = datetime.utcnow().date()
    key = (uid, ip, str(today))
    if key in _ip_log_cache:
        return
    _ip_log_cache.add(key)
    try:
        existing = UserIPLog.query.filter_by(user_id=uid, ip_address=ip, log_date=today).first()
        if existing:
            existing.last_seen_at = datetime.utcnow()
            existing.request_count = (existing.request_count or 0) + 1
        else:
            db.session.add(UserIPLog(
                user_id=uid, username=username,
                ip_address=ip, log_date=today,
            ))
            # Purge entries older than 5 days (only on new-entry path to keep it cheap)
            cutoff = datetime.utcnow() - timedelta(days=5)
            UserIPLog.query.filter(UserIPLog.first_seen_at < cutoff).delete(synchronize_session=False)
        db.session.commit()
    except Exception:
        db.session.rollback()
        _ip_log_cache.discard(key)

_defaults_seeded = False
# Public PWA endpoints that never touch the database: the service worker file
# and the Web Share Target bridge (it only echoes the shared file back to the
# requester's own browser — inventory writes go through /api/items/import).
# Skipping the DB hooks here removes a network round-trip (and on a cold
# instance, the first PostgreSQL connection) from the share startup path.
_PWA_DBFREE_PATHS = ('/sw.js', '/share-target', '/.well-known/assetlinks.json')

@app.before_request
def seed_defaults():
    if request.path in _PWA_DBFREE_PATHS:
        return
    global _defaults_seeded
    if not _defaults_seeded:
        _defaults_seeded = True
        for key in ('registration_open', 'invoicing_open'):
            if not SystemConfig.query.get(key):
                db.session.add(SystemConfig(key=key, value='1'))
        # Auto-add API key columns if missing (no manual migration needed)
        try:
            from sqlalchemy import text
            db.session.execute(text("ALTER TABLE settings ADD COLUMN IF NOT EXISTS groq_api_key VARCHAR(200)"))
            db.session.execute(text("ALTER TABLE settings ADD COLUMN IF NOT EXISTS gemini_api_key VARCHAR(200)"))
            db.session.execute(text("ALTER TABLE items ADD COLUMN IF NOT EXISTS vendor VARCHAR(50)"))
            db.session.execute(text("ALTER TABLE invoice_lines ADD COLUMN IF NOT EXISTS vendor VARCHAR(50)"))
            for table in ('items', 'invoice_lines'):
                for column, size in (('vendor_code', 100), ('vendor_name', 300), ('vendor_list_no', 100)):
                    db.session.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} VARCHAR({size})"))
            from supplier_discount import ensure_supplier_discounts
            ensure_supplier_discounts(db.session)
            db.session.execute(text("ALTER TABLE customers ADD COLUMN IF NOT EXISTS code VARCHAR(20)"))
            db.session.execute(text("ALTER TABLE customers ADD COLUMN IF NOT EXISTS opening_balance NUMERIC(10,2) DEFAULT 0"))
            db.session.execute(text("ALTER TABLE suppliers ADD COLUMN IF NOT EXISTS code VARCHAR(20)"))
            db.session.execute(text("ALTER TABLE suppliers ADD COLUMN IF NOT EXISTS opening_balance NUMERIC(10,2) DEFAULT 0"))
            db.session.commit()
        except Exception:
            db.session.rollback()

@app.before_request
def record_ip():
    if request.path in _PWA_DBFREE_PATHS:
        return
    uid = session.get('user_id') or session.get('superadmin_uid')
    username = session.get('username')
    if uid and username and not session.get('is_guest'):
        _log_user_ip(int(uid), username, get_client_ip())

def get_user_settings(user_id=None):
    """Get settings for the current user. Returns None if no settings exist."""
    uid = user_id or session.get('user_id')
    if not uid:
        return None
    return Settings.query.filter_by(user_id=uid).first()

def get_or_create_user_settings(user_id=None):
    """Get or create settings for the current user."""
    uid = user_id or session.get('user_id')
    if not uid:
        return None
    s = Settings.query.filter_by(user_id=uid).first()
    if not s:
        s = Settings(user_id=uid, shop_name='')
        db.session.add(s)
        db.session.flush()
    return s

@app.context_processor
def inject_header_business_name():
    """Provide the current user's business name to the shared header at render time."""
    s = get_user_settings()
    name = (s.shop_name or '').strip() if s else ''
    parts = name.split() if name else []
    return {
        'shop_name_primary': parts[0] if parts else '',
        'shop_name_accent': ' '.join(parts[1:]) if len(parts) > 1 else ''
    }

@app.before_request
def check_auth():
    session.permanent = True
    path = request.path
    if path.startswith('/api/whatsapp-agent/runner/'):
        # The narrowly scoped runner route verifies its own per-account token.
        return
    # Always allow auth routes, static, and public API
    if path.startswith('/auth') or path.startswith('/static') or path == '/':
        return
    # Public, no-session-needed PWA endpoints: the service worker and the
    # share-target bridge (transfers the shared file to the requester's own
    # browser only — inventory writes still require an authenticated session).
    if path in ('/sw.js', '/share-target', '/download/android', '/api/android/latest', '/.well-known/assetlinks.json'):
        return
    if path == '/api/forgot-password-request':
        return
    # Superadmin login page + public recovery endpoints — always accessible
    if path == '/superadmin/login':
        return
    if path in ('/api/superadmin/recovery-hint', '/api/superadmin/forgot-password', '/api/superadmin/verify-reset-code'):
        return
    # Superadmin — only their own panel + global items API
    if session.get('is_superadmin'):
        allowed_api = ('/superadmin', '/api/superadmin', '/api/items', '/api/categories', '/api/forgot-password-request')
        if any(path.startswith(p) for p in allowed_api):
            return
        return redirect('/superadmin/users')
    # Allow admin unlock and forgot password pages
    if path in ('/admin/unlock', '/admin/forgot-password'):
        return
    user_id = session.get('user_id')
    is_guest = session.get('is_guest')
    # Not logged in at all → welcome (remember the target page so the login
    # flow can return to it, e.g. a PWA share landing on /items?shared=1)
    if not user_id and not is_guest:
        if request.is_json:
            return jsonify({'error': 'Unauthorized'}), 401
        from urllib.parse import quote
        return redirect('/?next=' + quote(request.full_path.rstrip('?')))
    # Guest restrictions
    if is_guest:
        allowed = any(path.startswith(p) for p in GUEST_ALLOWED_PREFIXES)
        if not allowed:
            if request.is_json:
                return jsonify({'error': 'Registered accounts only'}), 403
            return render_template('guest_denied.html')
    # Suspension check — suspended users see locked page on every route
    if user_id:
        _u = User.query.get(user_id)
        if _u and _u.is_suspended:
            if request.is_json:
                return jsonify({'error': 'Your account has been suspended'}), 403
            return render_template('suspended.html')
    # Clear admin access when leaving admin pages
    if not path.startswith('/admin') and not path.startswith('/api'):
        session.pop('is_admin', None)

    # Setup completion check — restrict access until setup is done
    if user_id and not is_guest:
        s = get_user_settings()
        setup_done = s and s.shop_name and s.address and s.phone and s.whatsapp
        if not setup_done:
            # Auto-grant admin for setup page access
            if path.startswith('/admin/setup'):
                session['is_admin'] = True
            # Allow: billing page, api/settings, api/invoices (create/view only), admin/setup
            setup_allowed = ['/billing', '/api/settings', '/api/invoices', '/api/items',
                             '/api/customers', '/api/categories', '/pos-import', '/api/pos-backup/import', '/api/pos-backup/import-records', '/api/pos-backup/import-batch', '/api/pos-backup/supplier-cleanup-preview', '/api/pos-backup/supplier-cleanup', '/admin/setup',
                             '/admin/unlock', '/admin/forgot-password', '/api/change-login-password',
                             '/api/change-admin-password']
            if not any(path.startswith(p) or path == p for p in setup_allowed):
                if request.is_json:
                    return jsonify({'error': 'Please complete shop setup first'}), 403
                return render_template('setup_required.html')

    # Admin section requires admin session
    if path.startswith('/admin'):
        if not session.get('is_admin'):
            # Registered users (non-guest) → auto-grant admin if no admin password set
            s = get_user_settings()
            if not s or not s.admin_password_hash:
                session['is_admin'] = True
            elif session.get('user_id'):
                # Registered user must unlock admin once per session
                return redirect('/admin/unlock')
            else:
                return redirect('/?denied=1')


# ── Keep-alive ────────────────────────────────────────────────────────────────

@app.route('/api/keepalive', methods=['GET'])
def keepalive():
    try:
        db.session.execute(db.text('SELECT 1'))
        return jsonify({'status': 'ok'}), 200
    except Exception as e:
        return jsonify({'status': 'error', 'detail': str(e)}), 500

# ── Pages ─────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    if session.get('is_superadmin'):
        return redirect('/superadmin/users')
    if session.get('user_id') or session.get('is_guest'):
        return redirect('/billing')
    return render_template('welcome.html', denied=request.args.get('denied'),
                           android_apk_version=ANDROID_APK_VERSION)

@app.route('/pos-import')
def pos_import_page():
    return render_template('pos_import.html')

@app.route('/admin/login', methods=['GET'])
def admin_login_page():
    # If already logged in as admin, redirect to admin dashboard
    if session.get('is_admin'):
        return redirect('/admin/sales')
    return render_template('admin/login.html', username=session.get('username', ''))

# ── Auth routes ────────────────────────────────────────────────────────────────

@app.route('/auth/guest')
def auth_guest():
    session.clear()
    session.permanent = True
    session['is_guest'] = True
    target = request.args.get('next', '/billing')
    # Only local, relative destinations are accepted after guest sign-in.
    if not target.startswith('/') or target.startswith('//') or '\\' in target:
        target = '/billing'
    return redirect(target)

@app.route('/auth/register', methods=['POST'])
def auth_register():
    ip = get_client_ip()
    # 5 registrations per IP per 24 hours prevents spam account creation
    allowed, wait = _login_rate_check(ip, max_attempts=5, lockout_min=1440)
    if not allowed:
        return jsonify({'error': f'Too many registrations from this IP. Try again in {wait//3600+1} hours.'}), 429
    data = request.get_json()
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    if len(password) < 4:
        return jsonify({'error': 'Password must be at least 4 characters'}), 400
    if _cfg('registration_open', '1') == '0':
        return jsonify({'error': 'New registrations are currently closed by the administrator.'}), 403
    if username.lower() == 'admin':
        return jsonify({'error': 'Username not available'}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'Username already taken'}), 400
    user = User(username=username, password_hash=generate_password_hash(password))
    db.session.add(user)
    db.session.flush()  # get user.id

    # Create per-user settings
    s = Settings(user_id=user.id, shop_name='')
    db.session.add(s)

    # Set admin password if provided during registration
    admin_password = (data.get('admin_password') or '').strip()
    if admin_password:
        s.admin_password_hash = generate_password_hash(admin_password)

    db.session.commit()
    session.clear()
    session.permanent = True
    session['user_id'] = user.id
    session['username'] = user.username
    # New user always needs setup
    session['is_admin'] = True  # auto-grant admin for initial setup
    _login_rate_fail(ip, max_attempts=5, lockout_min=1440)  # count each registration toward the limit
    return jsonify({'success': True, 'needs_setup': True})

@app.route('/auth/login', methods=['POST'])
def auth_login():
    ip = get_client_ip()
    allowed, wait = _login_rate_check(ip, max_attempts=10, lockout_min=15)
    if not allowed:
        return jsonify({'error': f'Too many failed attempts. Try again in {wait//60+1} minutes.'}), 429
    data = request.get_json()
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    user = User.query.filter_by(username=username).first()
    # Always run check_password_hash to prevent timing-based username enumeration
    hash_to_check = user.password_hash if user else _DUMMY_HASH
    password_valid = check_password_hash(hash_to_check, password)
    if not user or not password_valid:
        _login_rate_fail(ip, max_attempts=10, lockout_min=15)
        return jsonify({'error': 'Invalid username or password'}), 401
    if user.is_suspended:
        return jsonify({'error': 'Account suspended. Contact your administrator.'}), 403
    _login_rate_clear(ip)
    if user.is_superadmin:
        session.clear()
        session.permanent = True
        session['is_superadmin'] = True
        session['superadmin_uid'] = user.id
        session['username'] = user.username
        return jsonify({'success': True, 'redirect': '/superadmin/users'})
    session.clear()
    session.permanent = True
    session['user_id'] = user.id
    session['username'] = user.username
    result = {'success': True, 'username': user.username}
    if data.get('enroll_fingerprint') is True:
        if os.environ.get('SECRET_KEY'):
            result.update(device_token=issue_token(app.secret_key, user, 'login'), username=user.username)
        else:
            result['fingerprint_error'] = 'Fingerprint setup requires a stable server SECRET_KEY.'
    return jsonify(result)

@app.route('/.well-known/assetlinks.json')
def android_credential_association():
    return jsonify([{'relation': ['delegate_permission/common.get_login_creds'],
                     'target': {'namespace': 'android_app', 'package_name': 'com.billmate.nativeapp',
                                'sha256_cert_fingerprints': ['32:46:3C:64:EB:7F:86:6B:74:BA:24:20:AB:7C:54:31:87:31:4D:66:34:7E:7D:2E:05:35:40:D4:87:35:71:76']}}])

@app.route('/auth/fingerprint/setup')
def fingerprint_setup():
    if not session.get('user_id') or session.get('is_guest'):
        return redirect('/')
    user = db.session.get(User, session['user_id'])
    if not user or user.is_suspended or user.is_superadmin:
        return redirect('/')
    if not session.get('is_admin'):
        return redirect('/admin/unlock')
    return render_template('fingerprint_setup.html', username=user.username)

@app.route('/auth/fingerprint/token', methods=['POST'])
def fingerprint_enrollment_token():
    """Reverify a password on the separate setup screen; never enroll during login."""
    uid = session.get('user_id')
    if not uid or session.get('is_guest'):
        return jsonify({'error': 'Log in before setting up fingerprint.'}), 401
    user = db.session.get(User, uid)
    if not user or user.is_suspended or user.is_superadmin:
        return jsonify({'error': 'Account unavailable.'}), 403
    data = request.get_json(silent=True) or {}
    if not os.environ.get('SECRET_KEY'):
        return jsonify({'error': 'Fingerprint setup is unavailable.'}), 503
    if data.get('kind') == 'admin':
        settings = get_user_settings()
        if not settings or not settings.admin_password_hash:
            return jsonify({'error': 'Set an admin password first.'}), 400
        # Uses the same lockout/recovery rules as ordinary admin unlock.
        if data.get('enroll_fingerprint') is not True:
            return jsonify({'error': 'Enrollment confirmation required.'}), 400
        return admin_unlock()
    if data.get('kind') != 'login':
        return jsonify({'error': 'Invalid access type.'}), 400
    ip = get_client_ip()
    allowed, _ = _login_rate_check(ip, max_attempts=10, lockout_min=15)
    if not allowed:
        return jsonify({'error': 'Too many attempts. Try again later.'}), 429
    if not check_password_hash(user.password_hash, (data.get('password') or '').strip()):
        _login_rate_fail(ip, max_attempts=10, lockout_min=15)
        return jsonify({'error': 'Wrong account password.'}), 401
    _login_rate_clear(ip)
    return jsonify({'device_token': issue_token(app.secret_key, user, 'login'), 'username': user.username})

@app.route('/auth/device-login', methods=['POST'])
def auth_device_login():
    """The APK releases this token only after an authenticated Keystore operation."""
    ip = get_client_ip()
    allowed, wait = _login_rate_check(ip)
    if not allowed:
        return jsonify({'error': 'Too many attempts. Please try again later.'}), 429
    data = request.get_json(silent=True) or {}
    kind = data.get('kind')
    try:
        payload = read_token(os.environ.get('SECRET_KEY'), data.get('token'))
    except ValueError:
        _login_rate_fail(ip)
        return jsonify({'error': 'Fingerprint access expired. Log in with your password to enable it again.', 'forget': True}), 401
    user = db.session.get(User, payload['uid'])
    if not user or user.is_suspended or user.is_superadmin:
        return jsonify({'error': 'Account unavailable. Use password login.', 'forget': True}), 403
    s = Settings.query.filter_by(user_id=user.id).first() if kind == 'admin' else None
    if kind == 'admin':
        if session.get('user_id') != user.id or session.get('is_guest'):
            return jsonify({'error': 'Log in to this account before unlocking admin.'}), 401
        if not s or not s.admin_password_hash:
            return jsonify({'error': 'Use your admin password to enable fingerprint again.', 'forget': True}), 401
        if s.admin_locked_until and datetime.utcnow() < s.admin_locked_until:
            return jsonify({'error': 'Admin access is locked. Try again after the lock expires.'}), 429
        # A pending recovery must run through the normal unlock flow.
        if s.admin_reset_requested_at and datetime.utcnow() - s.admin_reset_requested_at >= timedelta(hours=24):
            return jsonify({'error': 'Complete admin password recovery first.', 'forget': True}), 401
    if kind not in ('login', 'admin') or not matches_token(app.secret_key, payload, user, kind, s.admin_password_hash if s else ''):
        _login_rate_fail(ip)
        return jsonify({'error': 'Password changed. Enable fingerprint again using your new password.', 'forget': True}), 401
    _login_rate_clear(ip)
    if kind == 'login':
        session.clear()
        session.permanent = True
        session.update(user_id=user.id, username=user.username)
    else:
        s.admin_failed_attempts = 0
        s.admin_locked_until = None
        s.admin_reset_requested_at = None
        db.session.commit()
        session['is_admin'] = True
        if s.admin_password_is_temp:
            session['force_admin_pwd_change'] = True
    return jsonify({'success': True, 'redirect': '/admin/sales' if kind == 'admin' else '/billing'})

@app.route('/auth/admin-login', methods=['POST'])
def auth_admin_login():
    # All admin password entry points share the per-account lockout and recovery.
    return admin_unlock()

@app.route('/auth/logout')
def auth_logout():
    # Explicit logout must invalidate the server session and overwrite the
    # browser/WebView session cookie so reopening BillMate cannot restore it.
    session.clear()
    resp = redirect('/?logged_out=1')
    resp.delete_cookie(
        app.config.get('SESSION_COOKIE_NAME', 'session'),
        path=app.config.get('SESSION_COOKIE_PATH') or '/',
        domain=app.config.get('SESSION_COOKIE_DOMAIN'),
        secure=app.config.get('SESSION_COOKIE_SECURE', False),
        httponly=app.config.get('SESSION_COOKIE_HTTPONLY', True),
        samesite=app.config.get('SESSION_COOKIE_SAMESITE', 'Lax'),
    )
    return resp

@app.route('/auth/superadmin-login', methods=['POST'])
def auth_superadmin_login():
    ip = get_client_ip()
    allowed, wait = _login_rate_check(ip, max_attempts=5, lockout_min=30)
    if not allowed:
        return jsonify({'error': f'Too many failed attempts. Try again in {wait//60+1} minutes.'}), 429
    data = request.get_json()
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    user = User.query.filter_by(username=username, is_superadmin=True).first()
    # Always hash-check to prevent timing attack even when user not found
    hash_to_check = user.password_hash if user else _DUMMY_HASH
    password_ok = user and check_password_hash(hash_to_check, password)
    code_ok = (
        not password_ok
        and user
        and user.reset_code_hash
        and user.reset_code_expiry
        and datetime.utcnow() <= user.reset_code_expiry
        and check_password_hash(user.reset_code_hash, password)
    )
    if not password_ok and not code_ok:
        _login_rate_fail(ip, max_attempts=5, lockout_min=30)
        return jsonify({'error': 'Invalid super admin credentials'}), 401
    _login_rate_clear(ip)
    session.clear()
    session.permanent = True
    session['is_superadmin'] = True
    session['superadmin_uid'] = user.id
    session['username'] = user.username
    return jsonify({'success': True})

# ── Super Admin Pages & API ───────────────────────────────────────────────────

@app.route('/superadmin/login')
def superadmin_login_page():
    if session.get('is_superadmin'):
        return redirect('/superadmin/users')
    return render_template('superadmin/login.html')

@app.route('/superadmin/users')
def superadmin_users_page():
    return render_template('superadmin/users.html')

@app.route('/superadmin/items')
def superadmin_items_page():
    return render_template('superadmin/items.html')

def _require_superadmin():
    if not session.get('is_superadmin'):
        return jsonify({'error': 'Access denied'}), 403
    return None

@app.route('/api/superadmin/users')
def superadmin_get_users():
    denied = _require_superadmin()
    if denied: return denied
    search = (request.args.get('search') or '').strip()
    q = User.query.filter_by(is_superadmin=False)
    if search:
        q = q.filter(User.username.ilike('%' + search + '%'))
    users = q.order_by(User.created_at.desc()).all()
    result = []
    for u in users:
        s = Settings.query.filter_by(user_id=u.id).first()
        inv_count = Invoice.query.filter_by(user_id=u.id).count()
        item_count = Item.query.filter_by(user_id=u.id).count()
        admin_locked = bool(s and s.admin_locked_until and datetime.utcnow() < s.admin_locked_until)
        result.append({
            'id': u.id,
            'username': u.username,
            'shop_name': (s.shop_name if s else '') or '',
            'phone': (s.phone if s else '') or '',
            'whatsapp': (s.whatsapp if s else '') or '',
            'address': (s.address if s else '') or '',
            'invoice_count': inv_count,
            'item_count': item_count,
            'setup_done': bool(s and s.shop_name and s.address and s.phone),
            'is_suspended': bool(u.is_suspended),
            'admin_locked': admin_locked,
            'created_at': u.created_at.strftime('%Y-%m-%d') if u.created_at else '',
        })
    return jsonify({'users': result, 'total': len(result)})

@app.route('/api/superadmin/users/<int:uid>/reset-password', methods=['POST'])
def superadmin_reset_password(uid):
    denied = _require_superadmin()
    if denied: return denied
    data = request.get_json()
    new_pwd = (data.get('new_password') or '').strip()
    if not new_pwd or len(new_pwd) < 4:
        return jsonify({'error': 'Password must be at least 4 characters'}), 400
    user = User.query.get(uid)
    if not user or user.is_superadmin:
        return jsonify({'error': 'User not found'}), 404
    user.password_hash = generate_password_hash(new_pwd)
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/superadmin/users/<int:uid>', methods=['DELETE'])
def superadmin_delete_user(uid):
    denied = _require_superadmin()
    if denied: return denied
    user = User.query.get(uid)
    if not user or user.is_superadmin:
        return jsonify({'error': 'User not found'}), 404
    # Delete all cascading data
    from whatsapp_chat import ensure as ensure_agent_chat
    ensure_agent_chat()
    WhatsAppAgent.__table__.create(db.engine, checkfirst=True)
    WhatsAppConversation.query.filter_by(user_id=uid).delete()
    WhatsAppDraft.query.filter_by(user_id=uid).delete()
    WhatsAppPartyNumber.query.filter_by(user_id=uid).delete()
    WhatsAppAgent.query.filter_by(user_id=uid).delete()
    CustomerPayment.query.filter_by(user_id=uid).delete()
    SupplierPayment.query.filter_by(user_id=uid).delete()
    for inv in Invoice.query.filter_by(user_id=uid).all():
        db.session.delete(inv)
    for pur in Purchase.query.filter_by(user_id=uid).all():
        db.session.delete(pur)
    db.session.flush()
    UserItemDiscount.query.filter_by(user_id=uid).delete()
    UserItemOverride.query.filter_by(user_id=uid).delete()
    UserIPLog.query.filter_by(user_id=uid).delete()
    PasswordResetRequest.query.filter_by(user_id=uid).delete()
    Item.query.filter_by(user_id=uid).delete()
    Customer.query.filter_by(user_id=uid).delete()
    Supplier.query.filter_by(user_id=uid).delete()
    Settings.query.filter_by(user_id=uid).delete()
    db.session.delete(user)
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/superadmin/users/<int:uid>/clear-data', methods=['DELETE'])
def superadmin_clear_user_data(uid):
    denied = _require_superadmin()
    if denied: return denied
    user = User.query.get(uid)
    if not user or user.is_superadmin:
        return jsonify({'error': 'User not found'}), 404
    data = request.get_json() or {}
    targets = data.get('targets', [])
    if not targets:
        return jsonify({'error': 'No data types selected'}), 400
    if 'invoices' in targets:
        for inv in Invoice.query.filter_by(user_id=uid).all():
            db.session.delete(inv)
    if 'purchases' in targets:
        for pur in Purchase.query.filter_by(user_id=uid).all():
            db.session.delete(pur)
    if 'items' in targets:
        UserItemDiscount.query.filter_by(user_id=uid).delete()
        Item.query.filter_by(user_id=uid).delete()
    if 'customers' in targets:
        Customer.query.filter_by(user_id=uid).delete()
    if 'suppliers' in targets:
        Supplier.query.filter_by(user_id=uid).delete()
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/superadmin/users/<int:uid>/suspend', methods=['POST'])
def superadmin_suspend_user(uid):
    denied = _require_superadmin()
    if denied: return denied
    user = User.query.get(uid)
    if not user or user.is_superadmin:
        return jsonify({'error': 'User not found'}), 404
    user.is_suspended = True
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/superadmin/users/<int:uid>/unsuspend', methods=['POST'])
def superadmin_unsuspend_user(uid):
    denied = _require_superadmin()
    if denied: return denied
    user = User.query.get(uid)
    if not user or user.is_superadmin:
        return jsonify({'error': 'User not found'}), 404
    user.is_suspended = False
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/superadmin/users/<int:uid>/unlock-admin', methods=['POST'])
def superadmin_unlock_admin(uid):
    denied = _require_superadmin()
    if denied: return denied
    user = User.query.get(uid)
    if not user or user.is_superadmin:
        return jsonify({'error': 'User not found'}), 404
    s = Settings.query.filter_by(user_id=uid).first()
    if not s:
        return jsonify({'error': 'No settings found for this user'}), 404
    data = request.get_json() or {}
    new_pwd = (data.get('new_password') or '').strip()
    if not new_pwd or len(new_pwd) < 4:
        return jsonify({'error': 'New admin password must be at least 4 characters'}), 400
    s.admin_password_hash = generate_password_hash(new_pwd)
    s.admin_password_is_temp = True
    s.admin_locked_until = None
    s.admin_failed_attempts = 0
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/superadmin/change-own-password', methods=['POST'])
def superadmin_change_own_password():
    data = request.get_json()
    new_pwd = (data.get('new_password') or '').strip()
    if not new_pwd or len(new_pwd) < 4:
        return jsonify({'error': 'Password must be at least 4 characters'}), 400
    uid = session.get('superadmin_uid')
    user = User.query.get(uid)
    if not user or not user.is_superadmin:
        return jsonify({'error': 'Not found'}), 404
    user.password_hash = generate_password_hash(new_pwd)
    db.session.commit()
    return jsonify({'success': True})

# ── Superadmin recovery email management (requires SA session) ────────────────

@app.route('/api/superadmin/set-recovery-email', methods=['POST'])
def superadmin_set_recovery_email():
    if not session.get('is_superadmin'):
        return jsonify({'error': 'Superadmin only'}), 403
    email = (request.get_json() or {}).get('email', '').strip().lower()
    if not email or '@' not in email:
        return jsonify({'error': 'Valid email required'}), 400
    user = User.query.get(session['superadmin_uid'])
    user.recovery_email = email
    db.session.commit()
    return jsonify({'success': True, 'masked': _mask_email(email)})

@app.route('/api/superadmin/get-recovery-email')
def superadmin_get_recovery_email():
    if not session.get('is_superadmin'):
        return jsonify({'error': 'Superadmin only'}), 403
    user = User.query.get(session['superadmin_uid'])
    return jsonify({'email': user.recovery_email or '', 'masked': _mask_email(user.recovery_email) if user.recovery_email else ''})

# ── System config helpers ─────────────────────────────────────────────────────

def _cfg(key, default='1'):
    row = SystemConfig.query.get(key)
    return row.value if row else default

def _cfg_set(key, value):
    row = SystemConfig.query.get(key)
    if row:
        row.value = value
    else:
        db.session.add(SystemConfig(key=key, value=value))
    db.session.commit()

@app.route('/api/superadmin/system-config', methods=['GET'])
def get_system_config():
    if not session.get('is_superadmin'):
        return jsonify({'error': 'Superadmin only'}), 403
    return jsonify({
        'registration_open': _cfg('registration_open', '1') == '1',
        'invoicing_open':    _cfg('invoicing_open',    '1') == '1',
    })

@app.route('/api/superadmin/system-config', methods=['POST'])
def set_system_config():
    if not session.get('is_superadmin'):
        return jsonify({'error': 'Superadmin only'}), 403
    data = request.get_json() or {}
    if 'registration_open' in data:
        _cfg_set('registration_open', '1' if data['registration_open'] else '0')
    if 'invoicing_open' in data:
        _cfg_set('invoicing_open', '1' if data['invoicing_open'] else '0')
    return jsonify({'success': True})

# ── Per-user permissions ───────────────────────────────────────────────────────

PERM_FIELDS = ['perm_bill', 'perm_items', 'perm_customers', 'perm_suppliers', 'perm_purchases']

@app.route('/api/superadmin/users/<int:uid>/permissions', methods=['GET'])
def get_user_permissions(uid):
    if not session.get('is_superadmin'):
        return jsonify({'error': 'Superadmin only'}), 403
    u = User.query.get_or_404(uid)
    return jsonify({f: getattr(u, f) for f in PERM_FIELDS})

@app.route('/api/superadmin/users/<int:uid>/permissions', methods=['POST'])
def set_user_permissions(uid):
    if not session.get('is_superadmin'):
        return jsonify({'error': 'Superadmin only'}), 403
    u = User.query.get_or_404(uid)
    data = request.get_json() or {}
    for f in PERM_FIELDS:
        if f in data:
            setattr(u, f, bool(data[f]))
    db.session.commit()
    return jsonify({'success': True})

# ── Superadmin forgot-password flow (public — no session required) ────────────

def _mask_email(email):
    """Return a partially masked email: *********25@gmail.com"""
    try:
        local, domain = email.split('@', 1)
        if len(local) <= 2:
            masked_local = '*' * len(local)
        else:
            masked_local = '*' * (len(local) - 2) + local[-2:]
        return f'{masked_local}@{domain}'
    except Exception:
        return '***@***'

def _send_reset_email(to_email: str, code: str):
    smtp_user = os.environ.get('SMTP_USER', '')
    smtp_pass = os.environ.get('SMTP_PASS', '').replace(' ', '')
    smtp_host = os.environ.get('SMTP_HOST', 'smtp.gmail.com')
    smtp_port = int(os.environ.get('SMTP_PORT', '587'))
    if not smtp_user or not smtp_pass:
        raise RuntimeError('SMTP credentials not configured')
    msg = _get_mime_multipart().MIMEMultipart('alternative')
    msg['From'] = f'BillMate <{smtp_user}>'
    msg['To'] = to_email
    msg['Subject'] = 'BillMate — Super Admin Reset Code'
    body_text = (
        f'Your Super Admin reset code is:\n\n'
        f'  {code}\n\n'
        f'This code is valid for 24 hours.\n'
        f'You can still log in with your original password if you remember it.\n\n'
        f'If you did not request this, ignore this email.'
    )
    body_html = f'''
    <div style="font-family:sans-serif;max-width:480px;margin:auto;padding:32px;background:#f8f9fa;border-radius:16px">
      <h2 style="color:#1a1a2e;margin-bottom:8px">🔐 Super Admin Reset Code</h2>
      <p style="color:#555;margin-bottom:24px">Enter this code on the BillMate Super Admin login page:</p>
      <div style="background:#fff;border:2px solid #7c3aed;border-radius:12px;padding:20px 32px;text-align:center;margin-bottom:24px">
        <span style="font-size:2.4em;font-weight:800;letter-spacing:12px;color:#7c3aed;font-family:monospace">{code}</span>
      </div>
      <p style="color:#888;font-size:.85em">Valid for <strong>24 hours</strong>. Your original password still works if you remember it.</p>
      <p style="color:#bbb;font-size:.78em;margin-top:16px">If you did not request this, ignore this email.</p>
    </div>'''
    msg.attach(_get_mime_text().MIMEText(body_text, 'plain'))
    msg.attach(_get_mime_text().MIMEText(body_html, 'html'))
    with _get_smtplib().SMTP(smtp_host, smtp_port) as srv:
        srv.ehlo()
        srv.starttls()
        srv.login(smtp_user, smtp_pass)
        srv.sendmail(smtp_user, to_email, msg.as_string())

@app.route('/api/superadmin/recovery-hint')
def superadmin_recovery_hint():
    """Returns masked email hint — safe to call without auth."""
    user = User.query.filter_by(is_superadmin=True).first()
    if not user or not user.recovery_email:
        return jsonify({'hint': None})
    return jsonify({'hint': _mask_email(user.recovery_email)})

@app.route('/api/superadmin/forgot-password', methods=['POST'])
def superadmin_forgot_password():
    global _reset_attempts
    now = datetime.utcnow()
    # Check cooldown
    if _reset_attempts['locked_until'] and now < _reset_attempts['locked_until']:
        remaining = int((_reset_attempts['locked_until'] - now).total_seconds() / 60)
        return jsonify({'locked': True, 'minutes': remaining})
    email = (request.get_json() or {}).get('email', '').strip().lower()
    if not email:
        return jsonify({'match': False})
    user = User.query.filter_by(is_superadmin=True).first()
    if not user or not user.recovery_email:
        return jsonify({'match': False})
    if user.recovery_email.lower() != email:
        _reset_attempts['count'] += 1
        if _reset_attempts['count'] >= 3:
            _reset_attempts['locked_until'] = now + timedelta(hours=2)
            _reset_attempts['count'] = 0
            return jsonify({'locked': True, 'minutes': 120})
        return jsonify({'match': False, 'attempts_left': 3 - _reset_attempts['count']})
    # Correct email — reset counter
    _reset_attempts = {'count': 0, 'locked_until': None}
    code = f'{secrets.randbelow(10000):04d}'
    user.reset_code_hash = generate_password_hash(code)
    user.reset_code_expiry = datetime.utcnow() + timedelta(hours=24)
    db.session.commit()
    try:
        _send_reset_email(user.recovery_email, code)
    except Exception as e:
        app.logger.error(f'Reset email failed: {e}')
        # Be honest with the UI: the email did NOT go out. Surface a short reason
        # so the admin isn't told "code sent" when it silently failed.
        reason = str(e)
        if 'BadCredentials' in reason or '535' in reason:
            hint = 'Email service login was rejected (check Gmail app password).'
        elif 'not configured' in reason:
            hint = 'Email service is not configured on the server.'
        else:
            hint = 'The mail server could not be reached.'
        return jsonify({'match': True, 'email_failed': True, 'reason': hint})
    return jsonify({'match': True, 'email_failed': False})

_reset_verify_attempts: dict = {}  # ip -> {'count': int, 'locked_until': datetime|None}

@app.route('/api/superadmin/verify-reset-code', methods=['POST'])
def superadmin_verify_reset_code():
    """Verify the 4-digit code and start a session if valid."""
    ip = get_client_ip()
    now = datetime.utcnow()
    rec = _reset_verify_attempts.get(ip, {'count': 0, 'locked_until': None})
    if rec['locked_until'] and now < rec['locked_until']:
        wait = int((rec['locked_until'] - now).total_seconds())
        return jsonify({'error': f'Too many attempts. Try again in {wait}s.'}), 429
    code = (request.get_json() or {}).get('code', '').strip()
    if not code:
        return jsonify({'error': 'Code is required'}), 400
    user = User.query.filter_by(is_superadmin=True).first()
    if not user or not user.reset_code_hash or not user.reset_code_expiry:
        return jsonify({'error': 'Invalid or expired code'}), 401
    if datetime.utcnow() > user.reset_code_expiry:
        return jsonify({'error': 'Code has expired. Please request a new one.'}), 401
    if not check_password_hash(user.reset_code_hash, code):
        rec['count'] = rec.get('count', 0) + 1
        if rec['count'] >= 5:
            rec['locked_until'] = now + timedelta(minutes=30)
        _reset_verify_attempts[ip] = rec
        return jsonify({'error': 'Invalid code'}), 401
    _reset_verify_attempts.pop(ip, None)
    # Valid — log in
    session.clear()
    session.permanent = True
    session['is_superadmin'] = True
    session['superadmin_uid'] = user.id
    session['username'] = user.username
    return jsonify({'success': True})

# ── Password Reset Requests ───────────────────────────────────────────────────

@app.route('/api/forgot-password-request', methods=['POST'])
def forgot_password_request():
    data = request.get_json()
    username = (data.get('username') or '').strip()
    if not username:
        return jsonify({'error': 'Username is required'}), 400
    # If username belongs to a superadmin, redirect client to superadmin recovery flow
    if User.query.filter_by(username=username, is_superadmin=True).first():
        return jsonify({'superadmin': True})
    user = User.query.filter_by(username=username, is_superadmin=False).first()
    if not user:
        return jsonify({'error': 'Username not found'}), 404
    # Prevent duplicate pending requests
    existing = PasswordResetRequest.query.filter_by(user_id=user.id, status='pending').first()
    if existing:
        return jsonify({'error': 'A reset request is already pending for this account'}), 400
    req = PasswordResetRequest(username=username, user_id=user.id)
    db.session.add(req)
    db.session.commit()
    return jsonify({'success': True})

@app.route('/superadmin/messages')
def superadmin_messages_page():
    return render_template('superadmin/messages.html')

@app.route('/superadmin/ip-logs')
def superadmin_ip_logs_page():
    if not session.get('is_superadmin'):
        return redirect('/superadmin/users')
    return render_template('superadmin/ip_logs.html')

@app.route('/api/superadmin/ip-logs')
def superadmin_get_ip_logs():
    if not session.get('is_superadmin'):
        return jsonify({'error': 'Superadmin only'}), 403
    cutoff = datetime.utcnow() - timedelta(days=5)
    logs = (UserIPLog.query
            .filter(UserIPLog.first_seen_at >= cutoff)
            .order_by(UserIPLog.last_seen_at.desc())
            .all())
    return jsonify([{
        'username': l.username,
        'user_id': l.user_id,
        'ip': l.ip_address,
        'date': l.log_date.isoformat(),
        'first_seen': l.first_seen_at.strftime('%H:%M'),
        'last_seen': l.last_seen_at.strftime('%H:%M'),
        'count': l.request_count,
    } for l in logs])

@app.route('/api/superadmin/messages')
def superadmin_get_messages():
    denied = _require_superadmin()
    if denied: return denied
    requests = PasswordResetRequest.query.order_by(
        PasswordResetRequest.status.asc(),
        PasswordResetRequest.requested_at.desc()
    ).all()
    pending_count = PasswordResetRequest.query.filter_by(status='pending').count()
    return jsonify({
        'requests': [{
            'id': r.id,
            'username': r.username,
            'status': r.status,
            'requested_at': r.requested_at.strftime('%Y-%m-%d %H:%M') if r.requested_at else '',
            'resolved_at': r.resolved_at.strftime('%Y-%m-%d %H:%M') if r.resolved_at else None,
        } for r in requests],
        'pending_count': pending_count,
    })

@app.route('/api/superadmin/messages/<int:rid>/resolve', methods=['POST'])
def superadmin_resolve_message(rid):
    denied = _require_superadmin()
    if denied: return denied
    data = request.get_json()
    new_pwd = (data.get('new_password') or '').strip()
    if not new_pwd or len(new_pwd) < 4:
        return jsonify({'error': 'Password must be at least 4 characters'}), 400
    req = PasswordResetRequest.query.get_or_404(rid)
    user = User.query.get(req.user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    user.password_hash = generate_password_hash(new_pwd)
    req.status = 'resolved'
    req.resolved_at = datetime.utcnow()
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/superadmin/messages/<int:rid>/dismiss', methods=['POST'])
def superadmin_dismiss_message(rid):
    denied = _require_superadmin()
    if denied: return denied
    req = PasswordResetRequest.query.get_or_404(rid)
    req.status = 'dismissed'
    req.resolved_at = datetime.utcnow()
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/superadmin/pending-count')
def superadmin_pending_count():
    denied = _require_superadmin()
    if denied: return denied
    count = PasswordResetRequest.query.filter_by(status='pending').count()
    return jsonify({'count': count})

@app.route('/api/superadmin/items/bulk-delete', methods=['POST'])
def superadmin_bulk_delete_items():
    if not session.get('is_superadmin'):
        return jsonify({'error': 'Superadmin only'}), 403
    scope = (request.get_json() or {}).get('scope', 'all')
    query = Item.query.filter_by(is_global=True, is_active=True)
    if scope == 'recent':
        cutoff = datetime.utcnow() - timedelta(hours=24)
        query = query.filter(Item.created_at >= cutoff)
    # Single bulk UPDATE — one round-trip instead of one per row (was timing out)
    count = query.update({Item.is_active: False}, synchronize_session=False)
    db.session.commit()
    return jsonify({'deleted': count})

def _parse_offer_cell(cell_text):
    """
    Parse a discount/price cell from supplier offer HTML.

    Supplier files put either a discount percentage (e.g. "6.00%(waqas)") or a
    flat trade price (e.g. "19000 NET(waqas)") in the same column, optionally
    followed by an internal tag identifying who quoted the rate.

    Returns: {disc_pct, tp_override, rate_source}
      - disc_pct:    discount percent (None = leave existing values untouched)
      - tp_override: flat trade price (None = no override)
      - rate_source: trailing tag (e.g. 'waqas', ',', '.') or '' if absent
    """
    text = re.sub(r'\s+', ' ', cell_text or '').strip()
    if not text:
        return {'disc_pct': 0.0, 'tp_override': None, 'rate_source': ''}

    rate_source = ''
    m = re.search(r'\(([^)]*)\)\s*$', text)
    if m:
        rate_source = m.group(1).strip()
        text = text[:m.start()].strip()
    else:
        m = re.search(r'''(["'`])(.+?)\1\s*$''', text)
        if m:
            rate_source = m.group(2).strip()
            text = text[:m.start()].strip()

    text_upper = text.upper()
    nums = [float(x) for x in re.findall(r'[-+]?\d+(?:\.\d+)?', text)]

    if 'NET' in text_upper:
        return {'disc_pct': 0.0,
                'tp_override': nums[0] if nums else 0.0,
                'rate_source': rate_source}

    if not nums:
        if 'TP' in text_upper:
            return {'disc_pct': None, 'tp_override': None, 'rate_source': rate_source}
        return {'disc_pct': 0.0, 'tp_override': None, 'rate_source': rate_source}

    if len(nums) >= 2 and '%' in text and nums[1] >= 100:
        return {'disc_pct': nums[0], 'tp_override': nums[1], 'rate_source': rate_source}

    val = nums[0]
    if val >= 100 and '%' not in text:
        return {'disc_pct': 0.0, 'tp_override': val, 'rate_source': rate_source}

    return {'disc_pct': val, 'tp_override': None, 'rate_source': rate_source}


@app.route('/api/superadmin/items/import', methods=['POST'])
def superadmin_import_items():
    if not session.get('is_superadmin'):
        return jsonify({'error': 'Superadmin only'}), 403
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400
    f = request.files['file']
    if not f.filename:
        return jsonify({'error': 'Empty filename'}), 400
    try:
        html = f.read().decode('utf-8', errors='replace')
    except Exception:
        return jsonify({'error': 'Could not read file'}), 400

    # Vendor (business the file came from) — sent by the import dialog,
    # defaults to the first word of the filename if not provided.
    vendor = (request.form.get('vendor', '') or '').strip()[:50]
    if not vendor:
        vendor = os.path.splitext(f.filename)[0].strip().split(' ')[0][:50]

    # Load all existing global items once — keyed by (name, vendor) so that
    # importing the same item from a different vendor creates a new row.
    existing = Item.query.filter_by(is_global=True, is_active=True).all()
    existing_map = {(item.name.lower(), (item.vendor or '').lower()): item for item in existing}
    # Include soft-deleted global items in used_codes to avoid unique constraint violations
    used_codes = {r[0] for r in Item.query.filter_by(is_global=True).with_entities(Item.code).all()}
    code_counter = len(used_codes)

    def _next_code():
        nonlocal code_counter
        while True:
            code_counter += 1
            candidate = f'GITM{code_counter:04d}'
            if candidate not in used_codes:
                used_codes.add(candidate)
                return candidate

    def _clean(s):
        return re.sub(r'\s+', ' ', s).strip() if s else ''

    def _num(s):
        m = re.search(r'[-+]?\d+\.?\d*', _clean(s))
        return float(m.group()) if m else 0.0

    added = updated = skipped = 0

    supplier_map = {((i.vendor or '').lower(), i.vendor_list_no or '', i.vendor_code): i
                    for i in existing if i.vendor_code}

    def _upsert(name, tp, retail, disc_pct, bonus, tax_pct, rate_source='', stock_qty=0, vendor_code=''):
        nonlocal added, updated, skipped
        original_name = name.strip()
        name = _clean(name)
        if not name:
            skipped += 1
            return
        key = (name.lower(), (vendor or '').lower())
        supplier_key = (vendor.lower(), vendor_list_no, vendor_code)
        item = supplier_map.get(supplier_key) if vendor_code else existing_map.get(key)
        legacy = existing_map.get(key)
        if not item and vendor_code and legacy and not legacy.vendor_code:
            item = legacy
        if item:
            if disc_pct is not None:
                item.tp = tp
                item.retail_price = retail
                item.discount_pct = disc_pct
                item.tax_pct = tax_pct
            item.bonus_text = bonus
            item.rate_source = rate_source or None
            if vendor:
                item.vendor = vendor
            if own_stock or stock_qty > 0:
                item.qty = stock_qty
            updated += 1
        else:
            item = Item(
                user_id=None, is_global=True,
                code=_next_code(), name=name,
                retail_price=retail or 0, tp=tp or 0,
                discount_pct=disc_pct or 0, bonus_text=bonus,
                tax_pct=tax_pct, qty=stock_qty or 0,
                rate_source=rate_source or None,
                vendor=vendor or None,
            )
            db.session.add(item)
            existing_map[key] = item
            added += 1

        item.name = original_name
        item.vendor_code = vendor_code or None
        item.vendor_name = original_name
        item.vendor_list_no = vendor_list_no or None
        item.vendor_discount_pct = disc_pct
        if vendor_code:
            supplier_map[supplier_key] = item

    try:
        soup = _get_bs4().BeautifulSoup(html, 'html.parser')
        visible = soup.get_text(' ', strip=True)
        list_match = re.search(r'List\s*No\s*:?\s*([A-Za-z0-9+/_-]+)', visible, re.I)
        vendor_list_no = list_match.group(1) if list_match else ''
        new_rows = (link_rows if anas_format else []) if url else soup.find_all('tr', class_='item-row')
        if new_rows:
            for row in new_rows:
                tds = row.find_all('td')
                if len(tds) < 2:
                    continue
                name = tds[1].get_text().strip()
                tp = float(row.get('data-tp', 0) or 0)
                disc_pct = float(row.get('data-disc', 0) or 0)
                bonus = _clean(row.get('data-bonus', '') or '')
                tax_pct = float(row.get('data-tax', 0) or 0)
                rate_source = _clean(row.get('data-source', '') or '')
                retail = round(tp / 0.85, 2) if tp > 0 else 0
                _upsert(name, tp, retail, disc_pct, bonus, tax_pct, rate_source,
                        vendor_code=tds[0].get_text().strip())
        else:
            for row in (link_rows if url else soup.find_all('tr', class_='item')):
                tds = row.find_all('td')
                if len(tds) < 4:
                    continue
                if len(tds) >= 8:
                    name     = tds[2].get_text().strip()
                    parsed   = _parse_offer_cell(tds[3].get_text())
                    fallback_tp = _num(tds[4].get_text())
                    bonus    = ''
                    stock_qty = _num(tds[5].get_text()) if len(tds) >= 9 else 0
                else:
                    name     = tds[1].get_text().strip()
                    parsed   = _parse_offer_cell(tds[3].get_text())
                    bonus    = _clean(tds[4].get_text()) if len(tds) > 4 else ''
                    # 7-col layout: Code | Name | Order | Offer | Bonus | T.P | Tax
                    # TP is the second-to-last cell; last cell is Tax (often 0.00).
                    if len(tds) == 7:
                        fallback_tp = _num(tds[5].get_text()) or _num(tds[6].get_text())
                    else:
                        fallback_tp = _num(tds[-1].get_text())
                    stock_qty = 0

                disc_pct     = parsed['disc_pct']
                tp_override  = parsed['tp_override']
                rate_source  = parsed['rate_source']
                tp = tp_override if tp_override is not None else fallback_tp
                retail = round(tp / 0.85, 2) if tp and tp > 0 else 0
                _upsert(name, tp, retail, disc_pct, bonus, tax_pct=0,
                        rate_source=rate_source, stock_qty=stock_qty,
                        vendor_code=tds[1 if len(tds) >= 8 else 0].get_text().strip())

        db.session.commit()
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Import failed: {str(e)}'}), 500

    return jsonify({'added': added, 'updated': updated, 'skipped': skipped})

@app.route('/admin/unlock', methods=['GET', 'POST'])
def admin_unlock():
    if not session.get('user_id') or session.get('is_guest'):
        if request.is_json:
            return jsonify({'error': 'Log in before unlocking admin.'}), 401
        return redirect('/?next=/admin/unlock')
    def failure(message, status=401, **context):
        if request.is_json:
            return jsonify({'error': message}), status
        return render_template('admin/unlock.html', error=message,
                               username=session.get('username', ''), **context)
    s = get_user_settings()
    # No admin password set yet — grant access directly and prompt to set one
    if not s or not s.admin_password_hash:
        session['is_admin'] = True
        session.modified = True
        return redirect('/admin/setup')
    # Check if account is locked (per-user settings, so lock is inherently per-user)
    locked = False
    lock_minutes_left = 0
    if s.admin_locked_until and datetime.utcnow() < s.admin_locked_until:
        locked = True
        remaining = (s.admin_locked_until - datetime.utcnow()).total_seconds()
        lock_minutes_left = max(1, int(remaining // 60))
    elif s.admin_locked_until and datetime.utcnow() >= s.admin_locked_until:
        # Lock expired — clear it
        s.admin_locked_until = None
        s.admin_failed_attempts = 0
        db.session.commit()
    # Check if a reset was requested and 24hrs have passed
    if s.admin_reset_requested_at:
        elapsed = datetime.utcnow() - s.admin_reset_requested_at
        if elapsed >= timedelta(hours=24):
            # Reset admin password to user's login password
            user = User.query.get(session.get('user_id'))
            if user:
                s.admin_password_hash = user.password_hash
                s.admin_reset_requested_at = None
                s.admin_password_is_temp = True
                s.admin_failed_attempts = 0
                s.admin_locked_until = None
                db.session.commit()
                locked = False
    if request.method == 'POST':
        if locked:
            return failure(f'Account locked. Try again in {lock_minutes_left} min', 429,
                           locked=True, lock_minutes_left=lock_minutes_left)
        data = (request.get_json(silent=True) or {}) if request.is_json else request.form
        pwd = (data.get('password') or '').strip()
        if check_password_hash(s.admin_password_hash, pwd):
            # Success — clear failed attempts, cancel any pending reset
            s.admin_failed_attempts = 0
            s.admin_locked_until = None
            if s.admin_reset_requested_at:
                s.admin_reset_requested_at = None
            db.session.commit()
            session['is_admin'] = True
            if s.admin_password_is_temp:
                session['force_admin_pwd_change'] = True
            session.modified = True
            if request.is_json:
                result = {'success': True, 'redirect': '/admin/sales'}
                if data.get('enroll_fingerprint') is True:
                    user = db.session.get(User, session['user_id'])
                    if os.environ.get('SECRET_KEY'):
                        result.update(device_token=issue_token(app.secret_key, user, 'admin', s.admin_password_hash), username=user.username)
                    else:
                        result['fingerprint_error'] = 'Fingerprint setup requires a stable server SECRET_KEY.'
                return jsonify(result)
            return redirect('/admin/sales')
        # Wrong password — increment failed attempts
        s.admin_failed_attempts = (s.admin_failed_attempts or 0) + 1
        if s.admin_failed_attempts >= 3:
            s.admin_locked_until = datetime.utcnow() + timedelta(hours=1)
            db.session.commit()
            return failure('Too many failed attempts. Locked for 1 hour.', 429, locked=True, lock_minutes_left=60)
        db.session.commit()
        attempts_left = 3 - s.admin_failed_attempts
        return failure(f'Wrong password. {attempts_left} attempt(s) left before lockout.')
    # Check if reset is pending
    reset_pending = False
    reset_hours_left = 0
    if s.admin_reset_requested_at:
        elapsed = datetime.utcnow() - s.admin_reset_requested_at
        remaining = timedelta(hours=24) - elapsed
        if remaining.total_seconds() > 0:
            reset_pending = True
            reset_hours_left = max(1, int(remaining.total_seconds() // 3600))
    return render_template('admin/unlock.html', reset_pending=reset_pending, reset_hours_left=reset_hours_left,
                           locked=locked, lock_minutes_left=lock_minutes_left,
                           username=session.get('username', ''))

@app.route('/admin/forgot-password', methods=['POST'])
def admin_forgot_password():
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({'error': 'You must be logged in to request a reset'}), 401
    s = get_user_settings()
    if not s or not s.admin_password_hash:
        return jsonify({'error': 'No admin password set'}), 400
    if s.admin_reset_requested_at:
        elapsed = datetime.utcnow() - s.admin_reset_requested_at
        remaining = timedelta(hours=24) - elapsed
        if remaining.total_seconds() > 0:
            hrs = int(remaining.total_seconds() // 3600)
            mins = int((remaining.total_seconds() % 3600) // 60)
            return jsonify({'error': f'Reset already requested. Try again in {hrs}h {mins}m'}), 400
    s.admin_reset_requested_at = datetime.utcnow()
    db.session.commit()
    return jsonify({'success': True, 'message': 'Admin password will reset to your login password after 24 hours'})

@app.route('/api/change-login-password', methods=['POST'])
def change_login_password():
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({'error': 'Not logged in'}), 401
    data = request.get_json()
    current_pwd = (data.get('current_password') or '').strip()
    new_pwd = (data.get('new_password') or '').strip()
    if not current_pwd or not new_pwd:
        return jsonify({'error': 'Both current and new password are required'}), 400
    if len(new_pwd) < 4:
        return jsonify({'error': 'New password must be at least 4 characters'}), 400
    user = User.query.get(user_id)
    if not user or not check_password_hash(user.password_hash, current_pwd):
        return jsonify({'error': 'Current password is incorrect'}), 401
    user.password_hash = generate_password_hash(new_pwd)
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/change-admin-password', methods=['POST'])
def change_admin_password():
    if not session.get('is_admin'):
        return jsonify({'error': 'Admin access required'}), 403
    data = request.get_json()
    new_pwd = (data.get('new_password') or '').strip()
    if not new_pwd:
        return jsonify({'error': 'New password is required'}), 400
    if len(new_pwd) < 4:
        return jsonify({'error': 'Password must be at least 4 characters'}), 400
    s = get_user_settings()
    if not s:
        return jsonify({'error': 'Settings not found'}), 400
    s.admin_password_hash = generate_password_hash(new_pwd)
    s.admin_password_is_temp = False
    s.admin_reset_requested_at = None
    db.session.commit()
    session.pop('force_admin_pwd_change', None)
    return jsonify({'success': True})

# ── Customer backups ─────────────────────────────────────────────────────────
_BACKUP_FORMAT = 'billmate-backup'
_BACKUP_VERSION = 1
_BACKUP_TABLES = {
    'categories': Category,
    'items': Item,
    'customers': Customer,
    'suppliers': Supplier,
    'purchases': Purchase,
    'purchase_lines': PurchaseLine,
    'invoices': Invoice,
    'invoice_lines': InvoiceLine,
    'customer_payments': CustomerPayment,
    'supplier_payments': SupplierPayment,
    'user_item_discounts': UserItemDiscount,
    'user_item_overrides': UserItemOverride,
}
_BACKUP_SECRET_FIELDS = {'password_hash', 'admin_password_hash', 'groq_api_key',
                         'gemini_api_key', 'reset_code_hash', 'reset_code_expiry'}


def _backup_value(value):
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def _backup_row(obj, excluded=()):
    excluded = set(excluded)
    return {
        column.name: _backup_value(getattr(obj, column.name))
        for column in obj.__table__.columns
        if column.name not in excluded and column.name not in _BACKUP_SECRET_FIELDS
    }


def _backup_payload(uid):
    data = {}
    for name, model in _BACKUP_TABLES.items():
        query = model.query
        if name == 'categories':
            rows = query.all()
        elif name in ('purchase_lines', 'invoice_lines'):
            parent = PurchaseLine.purchase_id if name == 'purchase_lines' else InvoiceLine.invoice_id
            parent_model = Purchase if name == 'purchase_lines' else Invoice
            rows = query.join(parent_model).filter(parent_model.user_id == uid).all()
        else:
            rows = query.filter(model.user_id == uid).all()
        data[name] = [_backup_row(row, {'user_id'}) for row in rows]
    settings = Settings.query.filter_by(user_id=uid).first()
    data['settings'] = [_backup_row(settings, {'id', 'user_id', *_BACKUP_SECRET_FIELDS})] if settings else []
    return {
        'format': _BACKUP_FORMAT,
        'version': _BACKUP_VERSION,
        'created_at': datetime.utcnow().isoformat() + 'Z',
        'source_username': session.get('username', ''),
        'data': data,
    }


def _read_backup_payload():
    upload = request.files.get('file')
    if upload:
        try:
            raw = upload.read()
            if zipfile.is_zipfile(io.BytesIO(raw)):
                with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                    names = archive.namelist()
                    member = 'billmate-backup.json' if 'billmate-backup.json' in names else None
                    if not member:
                        member = next((name for name in names if name.endswith('.json')), None)
                    if not member:
                        return None
                    raw = archive.read(member)
            return json.loads(raw.decode('utf-8'))
        except (ValueError, TypeError, OSError, zipfile.BadZipFile, UnicodeDecodeError):
            return None
    return request.get_json(silent=True)


def _validate_backup(payload):
    if not isinstance(payload, dict) or payload.get('format') != _BACKUP_FORMAT:
        return 'Invalid BillMate backup file'
    if payload.get('version') != _BACKUP_VERSION or not isinstance(payload.get('data'), dict):
        return 'Unsupported or invalid backup version'
    if any(key not in payload['data'] for key in _BACKUP_TABLES):
        return 'Backup is missing required data sections'
    if any(not isinstance(payload['data'].get(key), list) for key in _BACKUP_TABLES):
        return 'Backup data sections must be lists'
    return None


@app.route('/api/backup/export')
def backup_export():
    uid = session.get('user_id')
    if not uid or session.get('is_guest'):
        return jsonify({'error': 'Registered account required'}), 403
    body = json.dumps(_backup_payload(uid), ensure_ascii=False, indent=2).encode('utf-8')
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as backup_zip:
        backup_zip.writestr('billmate-backup.json', body)
    archive.seek(0)
    return send_file(archive, mimetype='application/zip', as_attachment=True,
                     download_name='billmate-backup-' + datetime.now(timezone(timedelta(hours=5))).strftime('%Y-%m-%d') + '.zip', max_age=0)


@app.route('/api/backup/inspect', methods=['POST'])
def backup_inspect():
    if not session.get('user_id') or session.get('is_guest'):
        return jsonify({'error': 'Registered account required'}), 403
    payload = _read_backup_payload()
    error = _validate_backup(payload)
    if error:
        return jsonify({'error': error}), 400
    return jsonify({'valid': True, 'version': payload['version'], 'created_at': payload.get('created_at'),
                    'counts': {key: len(payload['data'][key]) for key in _BACKUP_TABLES}})


@app.route('/api/backup/restore', methods=['POST'])
def backup_restore():
    uid = session.get('user_id')
    if not uid or session.get('is_guest'):
        return jsonify({'error': 'Registered account required'}), 403
    if request.form.get('confirm') != 'RESTORE' and (request.get_json(silent=True) or {}).get('confirm') != 'RESTORE':
        return jsonify({'error': 'Type RESTORE to confirm'}), 400
    payload = _read_backup_payload()
    error = _validate_backup(payload)
    if error:
        return jsonify({'error': error}), 400

    def parsed(value, column):
        if value is None or not isinstance(column.type, (sa.Date, sa.DateTime, sa.Numeric)):
            return value
        if isinstance(column.type, sa.Numeric):
            return Decimal(str(value))
        return datetime.fromisoformat(value.replace('Z', '+00:00')) if isinstance(column.type, sa.DateTime) else date.fromisoformat(value)

    try:
        data = payload['data']
        maps = {name: {} for name in ('categories', 'items', 'customers', 'suppliers', 'purchases', 'invoices')}
        created = {name: 0 for name in _BACKUP_TABLES}

        for row in data['categories']:
            name = row.get('name')
            obj = Category.query.filter_by(name=name).first() if name else None
            if not obj:
                obj = Category(name=name, created_at=parsed(row.get('created_at'), Category.created_at.property.columns[0]))
                db.session.add(obj); db.session.flush(); created['categories'] += 1
            maps['categories'][row.get('id')] = obj.id

        def create_owned(name, model, extra=None, unique_field=None):
            for row in data[name]:
                source_id = row.get('id')
                values = {c.name: parsed(row.get(c.name), c) for c in model.__table__.columns
                          if c.name not in ('id', 'user_id') and row.get(c.name) is not None}
                if extra: values.update(extra(row, values))
                if unique_field and values.get(unique_field):
                    base = str(values[unique_field]); candidate = base; n = 1
                    while model.query.filter_by(user_id=uid, **{unique_field: candidate}).first():
                        n += 1; candidate = f'{base}-R{n}'
                    values[unique_field] = candidate
                obj = model(user_id=uid, **values); db.session.add(obj); db.session.flush()
                maps[name][source_id] = obj.id; created[name] += 1

        create_owned('customers', Customer, unique_field='code')
        create_owned('suppliers', Supplier, unique_field='code')
        create_owned('items', Item, lambda row, values: {'category_id': maps['categories'].get(row.get('category_id'))}, unique_field='code')
        create_owned('purchases', Purchase, lambda row, values: {'supplier_id': maps['suppliers'].get(row.get('supplier_id'))}, unique_field='purchase_number')
        create_owned('invoices', Invoice, lambda row, values: {'customer_id': maps['customers'].get(row.get('customer_id'))}, unique_field='invoice_number')

        for name, model, parent_key, parent_map in (
            ('purchase_lines', PurchaseLine, 'purchase_id', maps['purchases']),
            ('invoice_lines', InvoiceLine, 'invoice_id', maps['invoices']),
        ):
            for row in data[name]:
                values = {c.name: parsed(row.get(c.name), c) for c in model.__table__.columns
                          if c.name not in ('id', 'purchase_id', 'invoice_id') and row.get(c.name) is not None}
                values[parent_key] = parent_map.get(row.get(parent_key))
                if 'item_id' in values: values['item_id'] = maps['items'].get(row.get('item_id'))
                db.session.add(model(**values)); created[name] += 1

        for name, model in (('customer_payments', CustomerPayment), ('supplier_payments', SupplierPayment)):
            for row in data[name]:
                values = {c.name: parsed(row.get(c.name), c) for c in model.__table__.columns
                          if c.name not in ('id', 'user_id') and row.get(c.name) is not None}
                if 'customer_id' in values: values['customer_id'] = maps['customers'].get(row.get('customer_id'))
                if 'supplier_id' in values: values['supplier_id'] = maps['suppliers'].get(row.get('supplier_id'))
                db.session.add(model(user_id=uid, **values)); created[name] += 1

        for name, model in (('user_item_discounts', UserItemDiscount), ('user_item_overrides', UserItemOverride)):
            for row in data[name]:
                item_id = maps['items'].get(row.get('item_id'))
                if item_id:
                    existing = model.query.filter_by(user_id=uid, item_id=item_id).first()
                    values = {c.name: parsed(row.get(c.name), c) for c in model.__table__.columns
                              if c.name not in ('id', 'user_id', 'item_id') and row.get(c.name) is not None}
                    if existing:
                        for key, value in values.items():
                            setattr(existing, key, value)
                    else:
                        db.session.add(model(user_id=uid, item_id=item_id, **values)); created[name] += 1

        settings_rows = data.get('settings') or []
        if settings_rows:
            settings = get_or_create_user_settings(uid)
            settings_values = {c.name: parsed(settings_rows[0].get(c.name), c)
                               for c in Settings.__table__.columns
                               if c.name not in ('id', 'user_id') and c.name not in _BACKUP_SECRET_FIELDS
                               and settings_rows[0].get(c.name) is not None}
            for key, value in settings_values.items():
                setattr(settings, key, value)
        db.session.commit()
        return jsonify({'success': True, 'created': created})
    except Exception:
        db.session.rollback()
        return jsonify({'error': 'Backup could not be restored; no changes were saved'}), 400


@app.route('/setup')
def setup_page():
    return render_template('setup.html')

@app.route('/backup')
def backup_page():
    return render_template('setup.html', backup_only=True)

@app.route('/purchase')
def purchase_page():
    return render_template('purchase.html')

@app.route('/demand-search')
def demand_search_page():
    return render_template('demand_search.html', is_guest=bool(session.get('is_guest')))


@app.route('/items')
def items_page():
    if request.args.get('shared') == '1' and request.args.get('destination') != 'inventory':
        return redirect('/demand-search?shared=1')
    _t0 = time.perf_counter() if os.environ.get('BILLMATE_SHARE_TIMING') == '1' else None
    resp = render_template('items.html',
        can_delete_global=bool(session.get('is_admin') or session.get('is_superadmin')),
        is_guest=bool(session.get('is_guest'))
    )
    if _t0 is not None:
        print(f"[billmate-share-timing] /items render={(time.perf_counter()-_t0)*1000:.1f}ms", flush=True)
    return resp

@app.route('/customers')
def customers_page():
    return render_template('customers.html')

@app.route('/billing')
def billing_page():
    return render_template('billing.html', is_guest=bool(session.get('is_guest')))

@app.route('/payments')
def payments_page():
    return render_template('payments.html')


# ── Settings API ──────────────────────────────────────────────────────────────

@app.route('/api/settings', methods=['GET'])
def get_settings():
    s = get_user_settings()
    if not s:
        return jsonify({})
    return jsonify(s.to_dict())

@app.route('/api/settings', methods=['POST'])
def save_settings():
    data = request.get_json()
    s = get_or_create_user_settings()
    if not s:
        return jsonify({'error': 'Not logged in'}), 401
    s.shop_name = data.get('shop_name', '').strip()
    s.address   = data.get('address', '').strip()
    s.phone     = data.get('phone', '').strip()
    s.whatsapp  = data.get('whatsapp', '').strip()
    s.ntn       = data.get('ntn', '').strip()
    s.invoice_prefix = data.get('invoice_prefix', 'INV').strip() or 'INV'
    admin_pwd = (data.get('admin_password') or '').strip()
    if admin_pwd:
        s.admin_password_hash = generate_password_hash(admin_pwd)
    groq_key = (data.get('groq_api_key') or '').strip()
    if groq_key:
        s.groq_api_key = groq_key
    elif data.get('groq_api_key') == '':
        s.groq_api_key = None
    gemini_key_val = (data.get('gemini_api_key') or '').strip()
    if gemini_key_val:
        s.gemini_api_key = gemini_key_val
    elif data.get('gemini_api_key') == '':
        s.gemini_api_key = None
    db.session.commit()
    return jsonify({'success': True, 'settings': s.to_dict()})


# ── Categories API ─────────────────────────────────────────────────────────────

@app.route('/api/categories', methods=['GET'])
def get_categories():
    cats = Category.query.order_by(Category.name).all()
    return jsonify([c.to_dict() for c in cats])

@app.route('/api/categories', methods=['POST'])
def add_category():
    data = request.get_json()
    name = data.get('name', '').strip()
    if not name:
        return jsonify({'error': 'Name required'}), 400
    if Category.query.filter_by(name=name).first():
        return jsonify({'error': 'Category already exists'}), 400
    c = Category(name=name)
    db.session.add(c)
    db.session.commit()
    return jsonify(c.to_dict()), 201

@app.route('/api/categories/<int:cid>', methods=['DELETE'])
def delete_category(cid):
    uid = session.get('user_id')
    if not uid:
        return jsonify({'error': 'Access denied'}), 403
    u = User.query.get(uid)
    if not u or (not u.is_admin and not u.is_superadmin):
        return jsonify({'error': 'Only admins can delete categories'}), 403
    c = Category.query.get_or_404(cid)
    db.session.delete(c)
    db.session.commit()
    return jsonify({'success': True})


# ── Android offline bootstrap snapshot ────────────────────────────────────────
@app.route('/api/mobile-sync/bootstrap', methods=['GET'])
def mobile_sync_bootstrap():
    """Return the signed-in user's initial offline dataset without exposing secrets."""
    uid = session.get('user_id')
    if not uid or session.get('is_guest') or session.get('is_superadmin'):
        return jsonify({'error': 'A normal signed-in BillMate account is required.'}), 401

    user = User.query.get(uid)
    if not user:
        session.clear()
        return jsonify({'error': 'Session expired. Sign in again.'}), 401

    # Keep shared catalogue visibility and per-user overrides identical to billing.
    items = agent_inventory(uid)
    customers = []
    for customer in Customer.query.filter_by(user_id=uid).order_by(Customer.id).all():
        data = customer.to_dict()
        data['outstanding'] = customer_balance(customer.id, uid)
        customers.append(data)

    suppliers = []
    for supplier in Supplier.query.filter_by(user_id=uid).order_by(Supplier.id).all():
        data = supplier.to_dict()
        data['outstanding'] = supplier_balance(supplier.id, uid)
        suppliers.append(data)

    invoices = [inv.to_dict() for inv in
        Invoice.query.filter_by(user_id=uid).filter(Invoice.status != 'deleted')
        .order_by(Invoice.id).all()]
    purchases = [purchase.to_dict() for purchase in
        Purchase.query.filter_by(user_id=uid).order_by(Purchase.id).all()]
    customer_payments = [payment.to_dict() for payment in
        CustomerPayment.query.filter_by(user_id=uid).order_by(CustomerPayment.id).all()]
    supplier_payments = [payment.to_dict() for payment in
        SupplierPayment.query.filter_by(user_id=uid).order_by(SupplierPayment.id).all()]
    settings = get_user_settings()
    safe_settings = settings.to_dict() if settings else {}

    # This is a preview only; it does not reserve or consume an online invoice number.
    next_online = next_invoice_number()
    try:
        online_sequence = int(next_online.rsplit('-', 1)[1])
    except (ValueError, IndexError):
        online_sequence = 0

    return jsonify({
        'schema_version': 1,
        'server_time': datetime.now(timezone.utc).isoformat(),
        'account_id': uid,
        'permissions': {
            'billing': bool(user.perm_bill),
            'items': bool(user.perm_items),
            'customers': bool(user.perm_customers),
            'suppliers': bool(user.perm_suppliers),
            'purchases': bool(user.perm_purchases),
        },
        'numbering': {
            'next_online_invoice_number': next_online,
            'last_known_online_sequence': max(0, online_sequence - 1),
        },
        'settings': safe_settings,
        'categories': [category.to_dict() for category in Category.query.order_by(Category.name).all()],
        'items': items,
        'customers': customers,
        'suppliers': suppliers,
        'invoices': invoices,
        'purchases': purchases,
        'customer_payments': customer_payments,
        'supplier_payments': supplier_payments,
        'counts': {
            'items': len(items), 'customers': len(customers), 'suppliers': len(suppliers),
            'invoices': len(invoices), 'purchases': len(purchases),
            'customer_payments': len(customer_payments), 'supplier_payments': len(supplier_payments),
        },
    })


@app.route('/api/mobile-sync/operations', methods=['POST'])
def mobile_sync_operations():
    """Idempotently apply offline invoice creations while preserving M-numbering."""
    uid = session.get('user_id')
    if not uid or session.get('is_guest') or session.get('is_superadmin'):
        return jsonify({'error': 'A normal signed-in BillMate account is required.'}), 401
    user = User.query.get(uid)
    if not user or not user.perm_bill or _cfg('invoicing_open', '1') == '0':
        return jsonify({'error': 'Billing is not permitted for this account.'}), 403

    body = request.get_json(silent=True) or {}
    operation_id = str(body.get('operation_id') or '').strip()
    device_id = str(body.get('device_id') or '').strip()
    operation_type = str(body.get('operation_type') or '').strip()
    try:
        device_sequence = int(body.get('device_sequence'))
    except (TypeError, ValueError):
        return jsonify({'error': 'A valid device sequence is required.'}), 400
    if (not operation_id or len(operation_id) > 64 or not device_id or len(device_id) > 64
            or operation_type != 'invoice.create' or device_sequence < 1):
        return jsonify({'error': 'Invalid offline operation identity or type.'}), 400

    payload = body.get('payload')
    if not isinstance(payload, dict):
        return jsonify({'error': 'Offline invoice payload is required.'}), 400
    try:
        canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
        payload_hash = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
        raw_event_at = str(body.get('event_at') or '')
        event_at = datetime.fromisoformat(raw_event_at.replace('Z', '+00:00'))
        if event_at.tzinfo is not None:
            event_at = event_at.astimezone(timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError):
        return jsonify({'error': 'Invalid offline event timestamp or payload.'}), 400

    existing = MobileSyncOperation.query.filter_by(user_id=uid, operation_id=operation_id).first()
    if existing:
        if existing.payload_hash != payload_hash or existing.device_id != device_id:
            return jsonify({'error': 'Operation ID was already used with different data.'}), 409
        return jsonify(existing.result or {
            'operation_id': existing.operation_id, 'status': existing.status,
            'invoice_id': existing.invoice_id, 'conflict': existing.conflict,
        }), 200

    duplicate_sequence = MobileSyncOperation.query.filter_by(
        user_id=uid, device_id=device_id, device_sequence=device_sequence
    ).first()
    if duplicate_sequence:
        return jsonify({'error': 'Device sequence was already used by another operation.',
                        'operation_id': duplicate_sequence.operation_id}), 409

    invoice_data = payload.get('invoice')
    if not isinstance(invoice_data, dict):
        return jsonify({'error': 'Invoice data is missing.'}), 400
    invoice_number = str(invoice_data.get('invoice_number') or '').strip()
    if not re.fullmatch(r'M-[0-9]{1,12}', invoice_number):
        return jsonify({'error': 'Offline invoice number must use the M-number format.'}), 400
    if Invoice.query.filter_by(invoice_number=invoice_number).first():
        return jsonify({'error': 'Offline invoice number already exists. Resolve this numbering conflict before retrying.',
                        'conflict': {'type': 'invoice_number', 'invoice_number': invoice_number}}), 409

    lines_data = invoice_data.get('lines')
    if not isinstance(lines_data, list) or not lines_data or len(lines_data) > 500:
        return jsonify({'error': 'Invoice must contain between 1 and 500 lines.'}), 400

    customer_id = invoice_data.get('customer_id') or None
    customer = None
    if customer_id:
        customer = Customer.query.filter_by(id=customer_id, user_id=uid).first()
        if not customer:
            return jsonify({'error': 'Offline invoice customer is not available to this account.'}), 400

    item_ids = set()
    for ld in lines_data:
        if not isinstance(ld, dict):
            return jsonify({'error': 'Invalid invoice line.'}), 400
        if ld.get('item_id'):
            try:
                item_ids.add(int(ld['item_id']))
            except (TypeError, ValueError):
                return jsonify({'error': 'Invalid item reference in invoice.'}), 400
    locked_items = (_visible_items(uid).filter(Item.id.in_(item_ids)).with_for_update().all()
                    if item_ids else [])
    items_map = {item.id: item for item in locked_items}
    if item_ids - set(items_map):
        return jsonify({'error': 'One or more offline invoice items are no longer available.'}), 409

    operation = MobileSyncOperation(
        user_id=uid, device_id=device_id, operation_id=operation_id,
        device_sequence=device_sequence, operation_type=operation_type,
        payload_hash=payload_hash, payload=payload, event_at=event_at,
        received_at=datetime.utcnow(), status='received'
    )
    db.session.add(operation)
    try:
        db.session.flush()
    except Exception:
        db.session.rollback()
        existing = MobileSyncOperation.query.filter_by(user_id=uid, operation_id=operation_id).first()
        if existing and existing.payload_hash == payload_hash:
            return jsonify(existing.result or {'operation_id': operation_id, 'status': existing.status}), 200
        return jsonify({'error': 'Offline operation identity conflicts with an earlier sync.'}), 409

    invoice = Invoice(
        user_id=uid, invoice_number=invoice_number, customer_id=customer_id,
        customer_name_snap=(invoice_data.get('customer_name') or 'Walk-in').strip()[:150],
        customer_phone_snap=(invoice_data.get('customer_phone') or '').strip()[:30] or None,
        invoice_date=event_at.date(), notes=str(invoice_data.get('notes') or '').strip(),
        previous_balance=customer_balance(customer_id, uid) if customer_id else 0,
    )
    db.session.add(invoice)
    db.session.flush()

    stock_conflicts = []
    for line_data in lines_data:
        item = items_map.get(int(line_data['item_id'])) if line_data.get('item_id') else None
        try:
            qty = float(line_data.get('qty', 1))
            tp = float(line_data.get('tp', item.tp if item else 0))
            discount_pct = float(line_data.get('discount_pct', item.discount_pct if item else 0) or 0)
            tax_pct = float(line_data.get('tax_pct', item.tax_pct if item else 0) or 0)
            if not all(math.isfinite(v) for v in (qty, tp, discount_pct, tax_pct)) or qty <= 0 or tp < 0 or not 0 <= discount_pct <= 100 or tax_pct < 0:
                raise ValueError()
        except (TypeError, ValueError):
            db.session.rollback()
            return jsonify({'error': 'Invalid quantity, rate, discount or tax in offline invoice.'}), 400

        line = InvoiceLine(
            invoice_id=invoice.id, item_id=item.id if item else None,
            item_name=str(line_data.get('item_name') or (item.name if item else '')).strip()[:200],
            item_code=str(line_data.get('item_code') or (item.code if item else '')).strip()[:30],
            qty=qty, tp=tp, discount_pct=discount_pct,
            bonus_text=str(line_data.get('bonus_text') or '')[:100], tax_pct=tax_pct,
            rate_source=str(line_data.get('rate_source') or (item.rate_source if item else '') or '')[:50] or None,
            vendor=str(line_data.get('vendor') or (item.vendor if item else '') or '')[:50] or None,
            vendor_code=str(line_data.get('vendor_code') or (item.vendor_code if item else '') or '')[:100],
            vendor_name=str(line_data.get('vendor_name') or (item.vendor_name if item else '') or '')[:300],
            vendor_list_no=str(line_data.get('vendor_list_no') or (item.vendor_list_no if item else '') or '')[:100],
            vendor_discount_pct=(line_data.get('vendor_discount_pct')
                if line_data.get('vendor_discount_pct') not in (None, '') else item.vendor_discount_pct if item else None),
        )
        if not line.item_name:
            db.session.rollback()
            return jsonify({'error': 'Invoice line is missing an item name.'}), 400
        line.calculate_line_net()
        db.session.add(line)
        if item:
            stock_before = float(item.qty or 0)
            stock_after = round(stock_before - qty, 3)
            if stock_after < 0:
                stock_conflicts.append({
                    'item_id': item.id, 'item_name': item.name,
                    'stock_before_sync': stock_before, 'offline_sold_qty': qty,
                    'stock_after_sync': stock_after,
                })
            item.qty = stock_after

    try:
        discount_amount = float(invoice_data.get('discount_amount', 0) or 0)
        if not math.isfinite(discount_amount) or discount_amount < 0:
            raise ValueError()
        invoice.discount_amount = discount_amount
    except (TypeError, ValueError):
        db.session.rollback()
        return jsonify({'error': 'Invalid invoice discount.'}), 400
    invoice.recalculate_totals()
    amount_paid = invoice_data.get('amount_paid')
    if amount_paid is not None:
        try:
            paid_value = float(amount_paid or 0)
            if not math.isfinite(paid_value):
                raise ValueError()
            invoice.amount_paid = round(paid_value, 2)
        except (TypeError, ValueError):
            db.session.rollback()
            return jsonify({'error': 'Invalid amount paid in offline invoice.'}), 400
        if invoice.amount_paid < 0 or invoice.amount_paid > float(invoice.total):
            db.session.rollback()
            return jsonify({'error': 'Invalid amount paid in offline invoice.'}), 400
        invoice.status = 'posted'
        if customer:
            customer.balance = round(float(customer.balance or 0) + float(invoice.total) - invoice.amount_paid, 2)

    db.session.flush()
    operation.invoice_id = invoice.id
    operation.status = 'conflict' if stock_conflicts else 'committed'
    operation.committed_at = datetime.utcnow()
    operation.conflict = {'type': 'stock_oversell', 'items': stock_conflicts} if stock_conflicts else None
    result = {
        'operation_id': operation_id, 'status': operation.status,
        'invoice': invoice.to_dict(), 'event_at': event_at.isoformat() + 'Z',
        'received_at': operation.received_at.isoformat() + 'Z',
        'committed_at': operation.committed_at.isoformat() + 'Z',
        'conflict': operation.conflict,
    }
    operation.result = result
    try:
        db.session.commit()
    except sa.exc.IntegrityError:
        db.session.rollback()
        # The invoice number is globally unique. Two devices can independently
        # choose the same M-number while offline; keep the later operation queued
        # and return a clear conflict instead of creating duplicate bill numbers.
        collision = Invoice.query.filter_by(invoice_number=invoice_number).first()
        if collision:
            return jsonify({
                'error': 'Offline invoice number is already in use. This invoice was not synced.',
                'conflict': {'type': 'invoice_number', 'invoice_number': invoice_number},
                'operation_id': operation_id,
            }), 409
        return jsonify({'error': 'Offline operation conflicted with another saved record.'}), 409
    return jsonify(result), 201


# ── Items API ─────────────────────────────────────────────────────────────────

@app.route('/api/items', methods=['GET'])
def get_items():
    q = request.args.get('q', '').strip()
    uid = session.get('user_id')
    if session.get('is_superadmin') or session.get('is_guest'):
        uid = None
    return jsonify(agent_inventory(uid, q, request.args.getlist('vendor') or None))

@app.route('/api/items/history', methods=['GET'])
def get_billed_items():
    """Suggest previously billed items missing from today's supplier catalog."""
    uid = session.get('user_id')
    q = request.args.get('q', '').strip()[:100]
    if not uid or len(q) < 2:
        return jsonify([])
    rows = (db.session.query(InvoiceLine, Invoice.invoice_number)
            .join(Invoice, Invoice.id == InvoiceLine.invoice_id)
            .filter(Invoice.user_id == uid,
                    Invoice.status.notin_(['deleted', 'cancelled']),
                    ~Invoice.invoice_number.like('DRAFT-%'),
                    sa.or_(InvoiceLine.item_name.ilike(f'%{q}%'),
                           InvoiceLine.item_code.ilike(f'%{q}%')))
            .order_by(Invoice.id.desc(), InvoiceLine.id.desc())
            .limit(200).all())
    result, seen = [], set()
    for line, invoice_number in rows:
        name = (line.item_name or '').strip()
        if not name:
            continue
        key = (name.casefold(), (line.item_code or '').casefold(),
               (line.vendor or '').casefold())
        if key in seen:
            continue
        seen.add(key)
        result.append({
            'id': None, 'name': name, 'code': line.item_code or '',
            'tp': float(line.tp or 0), 'retail_price': 0,
            'discount_pct': float(line.discount_pct or 0),
            'tax_pct': float(line.tax_pct or 0), 'bonus_text': '',
            'qty': 0, 'historical': True, 'previous_invoice': invoice_number,
            'rate_source': line.rate_source or '', 'vendor': line.vendor or '',
            'vendor_code': line.vendor_code or '',
            'vendor_name': line.vendor_name or '',
            'vendor_list_no': line.vendor_list_no or '',
            'vendor_discount_pct': (float(line.vendor_discount_pct)
                                    if line.vendor_discount_pct is not None else None),
        })
        if len(result) >= 20:
            break
    return jsonify(result)

def _visible_items(uid):
    query = Item.query.filter_by(is_active=True)
    if not uid:
        return query.filter_by(is_global=True)
    return query.filter(db.or_(Item.user_id == uid, Item.is_global == True))

def agent_inventory(uid, q='', vendors=None):
    query = _visible_items(uid)
    if vendors is not None:
        query = query.filter(func.trim(func.coalesce(Item.vendor, '')).in_(vendors))
    if q:
        query = query.filter(sa.or_(Item.name.ilike(f'%{q}%'), Item.vendor_code.ilike(f'%{q}%'), Item.code.ilike(f'%{q}%')))
    items = query.order_by(Item.name).all()
    # Load per-user customisations for global items (single queries)
    user_discounts = {}
    user_overrides = {}
    if uid:
        for ud in UserItemDiscount.query.filter_by(user_id=uid).all():
            user_discounts[ud.item_id] = float(ud.discount_pct or 0)
        for ov in UserItemOverride.query.filter_by(user_id=uid).all():
            user_overrides[ov.item_id] = ov
    result = []
    for i in items:
        d = i.to_dict()
        if i.is_global and uid:
            d['discount_pct'] = user_discounts.get(i.id, 0)
            ov = user_overrides.get(i.id)
            if ov:
                if ov.tp is not None:          d['tp']           = float(ov.tp)
                if ov.retail_price is not None: d['retail_price'] = float(ov.retail_price)
                if ov.tax_pct is not None:      d['tax_pct']      = float(ov.tax_pct)
                if ov.bonus_text is not None:   d['bonus_text']   = ov.bonus_text
        result.append(d)
    return result

@app.route('/api/items/count', methods=['GET'])
def get_items_count():
    uid = session.get('user_id')
    if session.get('is_superadmin') or session.get('is_guest'):
        uid = None
    if not uid:
        private_count = 0
        global_count = Item.query.filter_by(is_active=True, is_global=True).count()
    else:
        private_count = Item.query.filter_by(is_active=True, user_id=uid, is_global=False).count()
        global_count = Item.query.filter_by(is_active=True, is_global=True).count()
    vendor = func.trim(func.coalesce(Item.vendor, ''))
    vendors = _visible_items(uid).with_entities(vendor, func.count(Item.id)).group_by(vendor).order_by(vendor).all()
    return jsonify({'private': private_count, 'global': global_count, 'total': private_count + global_count,
                    'vendors': [{'name': name, 'count': count} for name, count in vendors]})

@app.route('/api/items', methods=['POST'])
def add_item():
    if session.get('is_guest'):
        return jsonify({'error': 'Guest items are stored locally in your browser.'}), 403
    uid = session.get('user_id')
    if uid and not User.query.get(uid).perm_items:
        return jsonify({'error': 'You have been locked for this action. Contact your Admin.', 'locked': True}), 403
    data = request.get_json()
    name = data.get('name', '').strip()
    code = data.get('code', '').strip()
    if not name:
        return jsonify({'error': 'Name required'}), 400
    try:
        retail = float(data.get('retail_price', 0))
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid retail price'}), 400
    if retail <= 0:
        return jsonify({'error': 'Retail price must be greater than 0'}), 400

    uid = session.get('user_id')
    is_global = bool(data.get('is_global')) and (session.get('is_admin') or session.get('is_superadmin'))

    # Auto-generate code if not provided
    if not code:
        if is_global:
            count = Item.query.filter_by(is_global=True).count()
            code = f'GITM{count + 1:04d}'
            # Ensure uniqueness in case of gaps
            while Item.query.filter_by(code=code, user_id=None).first():
                count += 1
                code = f'GITM{count + 1:04d}'
        else:
            count = Item.query.filter_by(is_global=False, user_id=uid).count()
            code = f'ITM{count + 1:04d}'
            while Item.query.filter_by(code=code, user_id=uid).first():
                count += 1
                code = f'ITM{count + 1:04d}'

    # Prevent duplicate code per owner (global items use user_id=None)
    owner_id = None if is_global else uid
    if Item.query.filter_by(code=code, user_id=owner_id).first():
        return jsonify({'error': f'Item code {code} already exists'}), 400

    tp = float(data.get('tp') or Item.tp_from_retail(retail))
    disc_pct = float(data.get('discount_pct', 0) or 0)

    item = Item(
        user_id=owner_id,
        is_global=is_global,
        code=code,
        name=name,
        retail_price=retail,
        tp=tp,
        discount_pct=disc_pct if not is_global else 0,
        bonus_text=data.get('bonus_text', '').strip(),
        tax_pct=float(data.get('tax_pct', 0) or 0),
        qty=float(data.get('qty', 0) or 0),
        category_id=data.get('category_id') or None,
        vendor=(data.get('vendor', '') or '').strip()[:50] or None,
    )
    db.session.add(item)
    # Auto-create a supplier record for the vendor (private items only)
    if item.vendor and not is_global:
        _ensure_supplier(item.vendor, uid)
    db.session.flush()
    # Per-user discount on global items stored separately
    if is_global and uid and disc_pct:
        ud = UserItemDiscount(user_id=uid, item_id=item.id, discount_pct=disc_pct)
        db.session.add(ud)
    db.session.commit()
    d = item.to_dict()
    d['discount_pct'] = disc_pct
    return jsonify(d), 201

@app.route('/api/items/<int:iid>', methods=['PUT'])
def update_item(iid):
    item = Item.query.get_or_404(iid)
    uid = session.get('user_id')
    is_admin = session.get('is_admin') or session.get('is_superadmin')
    data = request.get_json()

    if item.is_global and not is_admin:
        # Regular user editing a global item → save as per-user override only
        ov = UserItemOverride.query.filter_by(user_id=uid, item_id=iid).first()
        if not ov:
            ov = UserItemOverride(user_id=uid, item_id=iid)
            db.session.add(ov)
        if 'tp' in data:
            ov.tp = float(data['tp'])
        if 'retail_price' in data:
            ov.retail_price = float(data['retail_price'])
        if 'tax_pct' in data:
            ov.tax_pct = float(data['tax_pct'] or 0)
        if 'bonus_text' in data:
            ov.bonus_text = data['bonus_text'].strip()
        # qty is shared stock — update directly on the global item
        if 'qty' in data:
            item.qty = float(data['qty'] or 0)
        # Discount still goes to UserItemDiscount
        if 'discount_pct' in data and uid:
            ud = UserItemDiscount.query.filter_by(user_id=uid, item_id=iid).first()
            disc_val = float(data['discount_pct'] or 0)
            if ud:
                ud.discount_pct = disc_val
            elif disc_val:
                db.session.add(UserItemDiscount(user_id=uid, item_id=iid, discount_pct=disc_val))
        db.session.commit()
        # Return item dict with overrides applied
        d = item.to_dict()
        if ov.tp is not None:           d['tp']           = float(ov.tp)
        if ov.retail_price is not None: d['retail_price'] = float(ov.retail_price)
        if ov.tax_pct is not None:      d['tax_pct']      = float(ov.tax_pct)
        if ov.bonus_text is not None:   d['bonus_text']   = ov.bonus_text
        ud = UserItemDiscount.query.filter_by(user_id=uid, item_id=iid).first()
        d['discount_pct'] = float(ud.discount_pct or 0) if ud else 0
        return jsonify(d)

    # Own private item OR admin editing global item → update the record directly
    if not item.is_global and item.user_id != uid:
        return jsonify({'error': 'Not your item'}), 403
    if 'name' in data:
        item.name = data['name'].strip()
    if 'retail_price' in data:
        item.retail_price = float(data['retail_price'])
    if 'tp' in data:
        item.tp = float(data['tp'])
    if 'discount_pct' in data and uid:
        ud = UserItemDiscount.query.filter_by(user_id=uid, item_id=iid).first()
        disc_val = float(data['discount_pct'] or 0)
        if ud:
            ud.discount_pct = disc_val
        elif disc_val:
            db.session.add(UserItemDiscount(user_id=uid, item_id=iid, discount_pct=disc_val))
    if 'bonus_text' in data:
        item.bonus_text = data['bonus_text'].strip()
    if 'tax_pct' in data:
        item.tax_pct = float(data['tax_pct'] or 0)
    if 'category_id' in data:
        item.category_id = data['category_id'] or None
    if 'qty' in data:
        item.qty = float(data['qty'] or 0)
    if 'vendor' in data:
        item.vendor = (data['vendor'] or '').strip()[:50] or None
        if item.vendor and not item.is_global:
            _ensure_supplier(item.vendor, uid)
    db.session.commit()
    d = item.to_dict()
    if uid:
        ud = UserItemDiscount.query.filter_by(user_id=uid, item_id=iid).first()
        d['discount_pct'] = float(ud.discount_pct or 0) if ud else 0
    return jsonify(d)

@app.route('/api/suppliers', methods=['GET'])
def get_suppliers():
    uid = session.get('user_id')
    if not uid:
        return jsonify([])
    q = request.args.get('q', '').strip()
    query = Supplier.query.filter_by(is_active=True, user_id=uid)
    if q:
        query = query.filter(Supplier.name.ilike(f'%{q}%') | Supplier.code.ilike(f'%{q}%'))
    return jsonify([s.to_dict() for s in query.order_by(Supplier.name).all()])

@app.route('/api/suppliers', methods=['POST'])
def add_supplier():
    uid = session.get('user_id')
    if uid and not User.query.get(uid).perm_suppliers:
        return jsonify({'error': 'You have been locked for this action. Contact your Admin.', 'locked': True}), 403
    data = request.get_json()
    name = data.get('name', '').strip()
    if not name:
        return jsonify({'error': 'Name required'}), 400
    s = Supplier(user_id=session.get('user_id'), code=_next_entity_code(Supplier, 'SUPP', uid),
                 name=name, phone=data.get('phone','').strip(), address=data.get('address','').strip(),
                 notes=data.get('notes','').strip(),
                 opening_balance=float(data.get('opening_balance', 0) or 0))
    db.session.add(s)
    db.session.commit()
    return jsonify(s.to_dict()), 201

@app.route('/api/suppliers/<int:sid>', methods=['PUT'])
def update_supplier(sid):
    s = Supplier.query.get_or_404(sid)
    uid = session.get('user_id')
    if not uid or s.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    data = request.get_json()
    if 'name' in data: s.name = data['name'].strip()
    if 'phone' in data: s.phone = data['phone'].strip()
    if 'address' in data: s.address = data['address'].strip()
    if 'notes' in data: s.notes = data['notes'].strip()
    if 'opening_balance' in data: s.opening_balance = float(data['opening_balance'] or 0)
    if not s.code:
        s.code = _next_entity_code(Supplier, 'SUPP', s.user_id)
    db.session.commit()
    return jsonify(s.to_dict())

@app.route('/api/suppliers/<int:sid>', methods=['DELETE'])
def delete_supplier(sid):
    s = Supplier.query.get_or_404(sid)
    uid = session.get('user_id')
    if not uid or s.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    s.is_active = False
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/purchases', methods=['GET'])
def get_purchases():
    uid = session.get('user_id')
    if not uid:
        return jsonify([])
    query = Purchase.query.filter_by(user_id=uid)
    purchases = query.order_by(Purchase.created_at.desc()).all()
    return jsonify([p.to_dict() for p in purchases])

@app.route('/api/purchase', methods=['POST'])
def save_purchase():
    uid = session.get('user_id')
    if uid and not User.query.get(uid).perm_purchases:
        return jsonify({'error': 'You have been locked for this action. Contact your Admin.', 'locked': True}), 403
    data = request.get_json()
    lines = data.get('lines', [])
    if not lines:
        return jsonify({'error': 'No items'}), 400

    # An invoice-linked supplier group may only create one purchase.
    source_invoice_id = data.get('source_invoice_id')
    source_invoice_number = (data.get('source_invoice_number') or '').strip()[:30] or None
    source_invoice_vendor = (data.get('source_invoice_vendor') or data.get('supplier_name') or '').strip()[:150] or None
    if source_invoice_id:
        try:
            source_invoice_id = int(source_invoice_id)
        except (TypeError, ValueError):
            return jsonify({'error': 'Invalid source invoice'}), 400
        inv = Invoice.query.filter_by(id=source_invoice_id, user_id=uid).first()
        if not inv:
            return jsonify({'error': 'Source invoice not found'}), 400
        existing = Purchase.query.filter_by(user_id=uid, source_invoice_id=source_invoice_id,
                                            source_invoice_vendor=source_invoice_vendor).first()
        if existing:
            return jsonify({'error': f'Purchase already created from {inv.invoice_number} for {source_invoice_vendor or existing.supplier_name}.',
                            'existing_purchase_id': existing.id,
                            'existing_purchase_number': existing.purchase_number}), 409
        source_invoice_number = inv.invoice_number

    # Generate purchase number
    last = Purchase.query.order_by(Purchase.id.desc()).first()
    num = (last.id + 1) if last else 1
    purchase_number = f'PUR-{num:04d}'

    total_cost = 0
    sup_id = data.get('supplier_id')
    if sup_id:
        sup = Supplier.query.get(sup_id)
        if not sup or sup.user_id != uid:
            return jsonify({'error': 'Invalid supplier'}), 400
    purchase = Purchase(
        user_id=session.get('user_id'),
        purchase_number=purchase_number,
        supplier_id=sup_id,
        supplier_name=data.get('supplier_name', 'Counter'),
        source_invoice_id=source_invoice_id,
        source_invoice_number=source_invoice_number,
        source_invoice_vendor=source_invoice_vendor,
    )
    db.session.add(purchase)
    db.session.flush()

    for line in lines:
        item = Item.query.get(line.get('item_id')) if line.get('item_id') else None
        item_name = line.get('item_name') or (item.name if item else '')
        if not item_name:
            continue
        qty_received = float(line.get('qty', 0))
        tp = float(line.get('tp', 0))
        retail = float(line.get('retail', 0))
        disc = float(line.get('disc', 0))
        tax = float(line.get('tax', 0))
        gross = tp * qty_received
        line_total = round(gross * (1 - disc/100) + qty_received * tax, 2)
        total_cost += line_total

        # Auto-create catalog item if not found (custom item from purchase)
        if not item and item_name:
            cnt = Item.query.filter_by(is_global=False, user_id=uid).count()
            auto_code = f'ITM{cnt + 1:04d}'
            while Item.query.filter_by(code=auto_code, user_id=uid).first():
                cnt += 1
                auto_code = f'ITM{cnt + 1:04d}'
            item = Item(
                user_id=uid,
                code=auto_code,
                name=item_name,
                retail_price=retail if retail > 0 else (tp / 0.85 if tp > 0 else 0),
                tp=tp if tp > 0 else (retail * 0.85 if retail > 0 else 0),
                discount_pct=0,
                vendor=purchase.supplier_name if purchase.supplier_name != 'Counter' else None,
                vendor_code=(line.get('vendor_code') or '').strip()[:100] or None,
                vendor_name=(line.get('vendor_name') or '').strip()[:300] or None,
                vendor_discount_pct=disc,
                bonus_text=(line.get('supplier_bonus') or '').strip()[:100],
                tax_pct=tax,
                qty=0,
            )
            db.session.add(item)
            db.session.flush()  # get item.id

        pl = PurchaseLine(purchase_id=purchase.id, item_id=item.id if item else None, item_name=item_name,
                          qty=qty_received, tp=tp, retail=retail, disc_pct=disc, tax=tax, line_total=line_total)
        db.session.add(pl)

        # Update stock and prices
        if item:
            item.qty = round(float(item.qty or 0) + qty_received, 3)
            if tp > 0: item.tp = tp
            if retail > 0: item.retail_price = retail
            item.tax_pct = tax
            # Purchase discount belongs to the supplier bill. Customer discounts
            # are managed separately in Billing / Inventory.

    purchase.total_cost = round(total_cost, 2)
    # Update supplier balance
    if purchase.supplier_id:
        sup = Supplier.query.get(purchase.supplier_id)
        if sup:
            sup.balance = round(float(sup.balance or 0) + float(purchase.total_cost), 2)
    db.session.commit()
    return jsonify(purchase.to_dict())

@app.route('/api/purchases/<int:pid>', methods=['DELETE'])
def delete_purchase(pid):
    p = Purchase.query.get_or_404(pid)
    uid = session.get('user_id')
    if not uid or p.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    # Reverse stock qty
    for line in p.lines:
        if line.item_id:
            item = Item.query.get(line.item_id)
            if item:
                item.qty = round(float(item.qty or 0) - float(line.qty), 3)
    # Reverse supplier balance
    if p.supplier_id:
        sup = Supplier.query.get(p.supplier_id)
        if sup:
            sup.balance = round(float(sup.balance or 0) - float(p.total_cost), 2)
    db.session.delete(p)
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/purchases/<int:pid>', methods=['PUT'])
def update_purchase(pid):
    p = Purchase.query.get_or_404(pid)
    uid = session.get('user_id')
    if not uid or p.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    data = request.get_json()
    old_supplier_id = p.supplier_id
    old_total = float(p.total_cost or 0)
    new_supplier_id = data.get('supplier_id')
    new_supplier = None
    if new_supplier_id:
        new_supplier = Supplier.query.get(new_supplier_id)
        if not new_supplier or new_supplier.user_id != uid or not new_supplier.is_active:
            return jsonify({'error': 'Invalid supplier'}), 400

    # Reverse old stock
    for line in p.lines:
        if line.item_id:
            item = Item.query.get(line.item_id)
            if item:
                item.qty = round(float(item.qty or 0) - float(line.qty), 3)

    # Delete old lines
    for line in list(p.lines):
        db.session.delete(line)
    db.session.flush()

    # Update header
    p.supplier_id = new_supplier.id if new_supplier else None
    p.supplier_name = new_supplier.name if new_supplier else data.get('supplier_name', 'Counter')
    if data.get('purchase_date'):
        from datetime import date as _date
        p.purchase_date = _date.fromisoformat(data['purchase_date'])

    # Re-add lines
    total_cost = 0
    for line in data.get('lines', []):
        item = Item.query.get(line.get('item_id')) if line.get('item_id') else None
        item_name = line.get('item_name') or (item.name if item else '')
        if not item_name:
            continue
        qty = float(line.get('qty', 0))
        tp = float(line.get('tp', 0))
        retail = float(line.get('retail', 0))
        disc = float(line.get('disc', 0))
        tax = float(line.get('tax', 0))
        gross = tp * qty
        line_total = round(gross * (1 - disc/100) + qty * tax, 2)
        total_cost += line_total

        # Auto-create catalog item if not found
        if not item and item_name:
            cnt = Item.query.filter_by(is_global=False, user_id=uid).count()
            auto_code = f'ITM{cnt + 1:04d}'
            while Item.query.filter_by(code=auto_code, user_id=uid).first():
                cnt += 1
                auto_code = f'ITM{cnt + 1:04d}'
            item = Item(
                user_id=uid,
                code=auto_code,
                name=item_name,
                retail_price=retail if retail > 0 else (tp / 0.85 if tp > 0 else 0),
                tp=tp if tp > 0 else (retail * 0.85 if retail > 0 else 0),
                discount_pct=0,
                vendor=p.supplier_name if p.supplier_name != 'Counter' else None,
                vendor_code=(line.get('vendor_code') or '').strip()[:100] or None,
                vendor_name=(line.get('vendor_name') or '').strip()[:300] or None,
                vendor_discount_pct=disc,
                bonus_text=(line.get('supplier_bonus') or '').strip()[:100],
                tax_pct=tax,
                qty=0,
            )
            db.session.add(item)
            db.session.flush()

        pl = PurchaseLine(purchase_id=p.id, item_id=item.id if item else None, item_name=item_name,
                          qty=qty, tp=tp, retail=retail, disc_pct=disc, tax=tax, line_total=line_total)
        db.session.add(pl)

        if item:
            item.qty = round(float(item.qty or 0) + qty, 3)
            if tp > 0: item.tp = tp
            if retail > 0: item.retail_price = retail
            item.tax_pct = tax
            if new_supplier and not item.is_global and item.user_id == uid and not item.vendor:
                item.vendor = new_supplier.name
            # Keep supplier purchase discounts separate from customer discounts.

    p.total_cost = round(total_cost, 2)
    if old_supplier_id:
        old_supplier = Supplier.query.get(old_supplier_id)
        if old_supplier:
            old_supplier.balance = round(float(old_supplier.balance or 0) - old_total, 2)
    if new_supplier:
        new_supplier.balance = round(float(new_supplier.balance or 0) + float(p.total_cost), 2)
    db.session.commit()
    return jsonify(p.to_dict())

@app.route('/api/items/<int:iid>', methods=['DELETE'])
def delete_item(iid):
    item = Item.query.get_or_404(iid)
    uid = session.get('user_id')
    # Only owner can delete private items; only admin can delete global items
    if item.is_global and not session.get('is_admin') and not session.get('is_superadmin'):
        return jsonify({'error': 'Only admin can delete global items'}), 403
    if not item.is_global and item.user_id != uid:
        return jsonify({'error': 'Not your item'}), 403
    item.is_active = False
    db.session.commit()
    return jsonify({'success': True})


@app.route('/api/items/bulk-delete', methods=['POST'])
def bulk_delete_items():
    if session.get('is_guest'):
        return jsonify({'error': 'Guests cannot delete items.'}), 403
    uid = session.get('user_id')
    data = request.get_json() or {}
    scope = data.get('scope', 'all')  # 'all', 'recent', or 'vendor'

    # Base query: the user's own private items only — never global items.
    query = Item.query.filter_by(user_id=uid, is_active=True, is_global=False)

    vendor = (data.get('vendor', '') or '').strip()
    if scope == 'vendor':
        # Clear items for ONE vendor only. Exact-match on the stored vendor
        # string (same identity semantics as the Items-page vendor filter) —
        # no substring/LIKE/case-insensitive matching.
        if not vendor:
            return jsonify({'error': 'Vendor is required for vendor-scoped clear'}), 400
        if len(vendor) > 50:
            return jsonify({'error': 'Invalid vendor'}), 400
        query = query.filter(Item.vendor == vendor)
    elif scope == 'recent':
        # Items added in the last import session: those created today or
        # during the most recent batch (last 24 hours as a practical window)
        cutoff = datetime.utcnow() - timedelta(hours=24)
        query = query.filter(Item.created_at >= cutoff)

    # Vendor clears permanently remove items that have no historical references.
    # Referenced items are retained as inactive so invoice/purchase history stays valid.
    permanently_deleted = 0
    preserved = 0
    if scope in ('vendor', 'all'):
        invoice_ref = db.session.query(InvoiceLine.id).filter(
            InvoiceLine.item_id == Item.id
        ).exists()
        purchase_ref = db.session.query(PurchaseLine.id).filter(
            PurchaseLine.item_id == Item.id
        ).exists()
        referenced = invoice_ref | purchase_ref

        removable = query.filter(~referenced)
        preserved = query.filter(referenced).update(
            {Item.is_active: False}, synchronize_session=False
        )
        permanently_deleted = removable.count()
        removable_ids = removable.with_entities(Item.id).subquery()

        # Remove per-user item data before deleting the item rows.
        db.session.query(UserItemDiscount).filter(
            UserItemDiscount.item_id.in_(db.select(removable_ids.c.id))
        ).delete(synchronize_session=False)
        db.session.query(UserItemOverride).filter(
            UserItemOverride.item_id.in_(db.select(removable_ids.c.id))
        ).delete(synchronize_session=False)
        removable.delete(synchronize_session=False)
        count = permanently_deleted + preserved
    else:
        # Single bulk UPDATE — one round-trip to the DB instead of one per row.
        # Row-by-row updates over a remote DB were slow enough to time out.
        count = query.update({Item.is_active: False}, synchronize_session=False)

    db.session.commit()
    return jsonify({
        'deleted': count,
        'permanently_deleted': permanently_deleted,
        'preserved': preserved,
        'scope': scope,
        'vendor': vendor if scope == 'vendor' else None,
    })


def _fetch_supplier_offer(url):
    from http.client import HTTPSConnection, HTTPException

    providers = (
        ('tehseentraders.com', r'/offer-upload/index\.php\?open=[A-Za-z0-9_-]{1,200}', 'myTable', 'item'),
        ('anas-system.com', r'/clients/view/[0-9]{1,20}/[A-Fa-f0-9]{32}\?expires=[0-9]{1,12}', 'itemsBody', 'item-row'),
        ('anassystem.com', r'/dotnetclients/s/[A-Za-z0-9_-]{8,128}', 'itemsBody', 'item-row'),
    )
    for host, path_pattern, table_id, row_class in providers:
        origin = 'https://' + host
        path = url.removeprefix(origin)
        if url.startswith(origin) and re.fullmatch(path_pattern, path):
            break
    else:
        raise ValueError('Use a supported Tehseen Traders or Anas System HTTPS offer link.')
    limit = 8 * 1024 * 1024
    connection = HTTPSConnection(host, timeout=20)
    try:
        connection.request('GET', path, headers={'User-Agent': 'Mozilla/5.0 (compatible; Billmate Offer Import)'})
        with connection.getresponse() as response:
            if host in ('anas-system.com', 'anassystem.com') and response.status in (401, 403, 410):
                raise ValueError('Anas System denied access. Ask your vendor for a fresh offer link.')
            if response.status != 200 or response.headers.get_content_type() != 'text/html':
                raise ValueError('The supplier link did not return an offer page.')
            html = response.read(limit + 1)
            if len(html) > limit:
                raise ValueError('The supplier page exceeds the 8 MB link limit.')
    except (OSError, HTTPException):
        raise ValueError('Could not download the supplier list. Try again.') from None
    finally:
        connection.close()
    from supplier_showcase import decode_showcase_html
    soup = _get_bs4().BeautifulSoup(decode_showcase_html(html.decode('utf-8', errors='replace')), 'html.parser')
    table = soup.find('tbody', id=table_id)
    if not table or not html.rstrip(b' \r\n\t\x1a').lower().endswith(b'</html>'):
        raise ValueError('The supplier page is incomplete or has no offer table.')
    return soup, table.find_all('tr', class_=row_class, recursive=False)


INVENTORY_CHUNK_THRESHOLD = 4_400_000
INVENTORY_CHUNK_BYTES = 2_000_000
INVENTORY_UPLOAD_MAX_BYTES = 15 * 1024 * 1024
INVENTORY_FILE_EXTENSIONS = {'.html', '.htm', '.csv', '.txt'}


def _ensure_inventory_upload_table(table):
    connection = db.session.connection()
    if sa.inspect(connection).has_table(table.name):
        return
    if connection.dialect.name == 'postgresql':
        # Serialize first use across serverless instances, with no changes to existing tables.
        connection.execute(sa.text('SELECT pg_advisory_xact_lock(181991033, 426194)'))
    table.create(connection, checkfirst=True)


@app.post('/api/items/import/chunk')
def import_inventory_chunk():
    from models import InventoryUpload, User

    if session.get('is_guest'):
        return jsonify({'error': 'Guests cannot import items.'}), 403
    uid = session.get('user_id')
    if not uid:
        return jsonify({'error': 'Login required'}), 401
    if not re.search(r'\bBillMateNative/', request.user_agent.string):
        return jsonify({'error': 'Chunked imports are available in the BillMate Android app.'}), 403

    upload_id = request.form.get('upload_id', '')
    digest = request.form.get('digest', '')
    filename = request.form.get('filename', '')
    vendor = request.form.get('vendor', '').strip()
    part = request.files.get('chunk')
    try:
        size = int(request.form.get('size', ''))
        offset = int(request.form.get('offset', ''))
    except ValueError:
        return jsonify({'error': 'Invalid chunk size or offset.'}), 400
    if (not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', upload_id)
            or not re.fullmatch(r'[0-9a-f]{64}', digest)
            or not 0 < len(filename) <= 200 or len(vendor) > 200
            or os.path.splitext(filename)[1].lower() not in INVENTORY_FILE_EXTENSIONS
            or not INVENTORY_CHUNK_THRESHOLD < size <= INVENTORY_UPLOAD_MAX_BYTES
            or not 0 <= offset < size or offset % INVENTORY_CHUNK_BYTES or part is None):
        return jsonify({'error': 'Invalid inventory upload chunk.'}), 400
    expected = min(INVENTORY_CHUNK_BYTES, size - offset)
    chunk = part.read(expected + 1)
    if len(chunk) != expected:
        return jsonify({'error': 'Incomplete inventory upload chunk.'}), 400

    # Serialize a user's upload requests across Vercel instances, including final retries.
    user = User.query.filter_by(id=uid).with_for_update().first()
    if user is None or not user.perm_items:
        return jsonify({'error': 'Inventory access is required.'}), 403
    _ensure_inventory_upload_table(InventoryUpload.__table__)
    now = datetime.utcnow()
    InventoryUpload.query.filter_by(user_id=uid).filter(InventoryUpload.expires_at <= now).delete()
    upload = db.session.get(InventoryUpload, (uid, upload_id))
    if upload is None:
        if offset:
            return jsonify({'error': 'Upload expired. Tap Import to start again.', 'restart': True}), 409
        if InventoryUpload.query.filter_by(user_id=uid, result=None).count() >= 4:
            return jsonify({'error': 'Too many unfinished inventory uploads. Try again later.'}), 429
        upload = InventoryUpload(user_id=uid, upload_id=upload_id, filename=filename,
                                 vendor=vendor, size=size, digest=digest, data=b'')
        db.session.add(upload)
    elif (filename, vendor, size, digest) != (upload.filename, upload.vendor, upload.size, upload.digest):
        return jsonify({'error': 'Upload details changed. Select the file again.'}), 409
    if upload.result is not None:
        return jsonify(upload.result)

    upload.expires_at = now + timedelta(hours=1)
    received = len(upload.data)
    if offset < received and upload.data[offset:offset + expected] == chunk:
        return jsonify({'received': received})
    if offset != received:
        return jsonify({'error': 'Upload chunks arrived out of order.'}), 409

    upload.data += chunk
    if len(upload.data) < size:
        db.session.commit()
        return jsonify({'received': len(upload.data)})
    if hashlib.sha256(upload.data).hexdigest() != digest:
        db.session.delete(upload)
        db.session.commit()
        return jsonify({'error': 'The file could not be verified. Tap Import to retry.', 'restart': True}), 422

    file = FileStorage(stream=io.BytesIO(upload.data), filename=filename)
    return import_items(assembled_file=file, completed_upload=upload)


@app.route('/api/items/import/detect-vendor', methods=['POST'])
def detect_supplier_offer_vendor():
    if session.get('is_guest'):
        return jsonify({'error': 'Guests cannot import items.'}), 403
    uid = session.get('user_id')
    if not uid:
        return jsonify({'error': 'Login required'}), 401
    url = request.form.get('offer_url', '').strip()
    try:
        soup, _rows = _fetch_supplier_offer(url)
    except ValueError as error:
        return jsonify({'error': str(error)}), 400
    candidates = []
    for selector in ('h1.shopname', 'h2.shopname', '.invoice-box tr.top h2',
                     '[itemprop="legalName"]', '.company-name', '.business-name', '#shopName'):
        node = soup.select_one(selector)
        value = re.sub(r'\s+', ' ', node.get_text(' ', strip=True)).strip() if node else ''
        if value and value.casefold() not in {'anas system', 'anas', 'tehseen traders',
                                               'tehseen', 'offer upload', 'supplier offer', 'online offer'}:
            candidates.append(value[:100])
    if not candidates:
        for script in soup.find_all('script'):
            source = script.string or script.get_text()
            match = re.search(r'\bOFFLINE_META\s*=\s*\{[^}]*?shopTitle\s*:\s*(["\'])(.*?)\1', source, re.S)
            if match:
                value = re.sub(r'\s+', ' ', match.group(2)).strip()
                if value and value.casefold() not in {'anas system', 'tehseen traders'}:
                    candidates.append(value[:100])
                    break
    unique = list(dict.fromkeys(candidates))
    if len(unique) != 1:
        return jsonify({'detected': '', 'matched': '',
                        'message': 'Could not confidently identify the supplier. Please select it manually.'})
    detected = unique[0]
    normalize = lambda value: re.sub(r'[^\w]', '', value.casefold(), flags=re.UNICODE)
    matches = [s for s in Supplier.query.filter_by(user_id=uid, is_active=True).all()
               if s.name.strip().casefold() != 'stock' and normalize(s.name) == normalize(detected)]
    if len(matches) != 1:
        return jsonify({'detected': detected, 'matched': '',
                        'message': 'Offer identifies ' + detected + ', but it does not exactly match one saved supplier. Please choose manually.'})
    return jsonify({'detected': detected, 'matched': matches[0].name,
                    'message': 'Supplier identified. You can now preview the import.'})


@app.route('/api/items/import', methods=['POST'])
def import_items(assembled_file=None, completed_upload=None):
    if session.get('is_guest'):
        return jsonify({'error': 'Guests cannot import items.'}), 403
    if not session.get('user_id'):
        return jsonify({'error': 'Login required'}), 401
    url = '' if assembled_file is not None else request.form.get('offer_url', '').strip()
    link_rows = []
    if url:
        import hashlib

        supplier_name = request.form.get('vendor', '').strip()
        supplier = Supplier.query.filter_by(
            user_id=session['user_id'], is_active=True, name=supplier_name).first()
        if not supplier or supplier.name.strip().casefold() == 'stock':
            return jsonify({'error': 'Choose an existing supplier from your Billmate list.'}), 400
        vendor = supplier.name.strip()[:50]
        try:
            soup, link_rows = _fetch_supplier_offer(url)
            rows = [[td.get_text(' ', strip=True) for td in row.find_all('td', recursive=False)]
                    for row in link_rows]
            anas_format = bool(link_rows and 'item-row' in link_rows[0].get('class', []))
            if not rows or any(len(row) != (7 if anas_format else 6) or not row[1] for row in rows):
                raise ValueError('The supplier table contains no items or has incomplete rows.')
        except ValueError as error:
            return jsonify({'error': str(error)}), 400
        signature = hashlib.sha256(json.dumps(
            [url, supplier.id, vendor, rows, [row.attrs for row in link_rows]]).encode()).hexdigest()
        if request.form.get('preview') == '1':
            sample = []
            for _, name, _, offer, bonus, price, *rest in rows[:4]:
                parsed = _parse_offer_cell(offer)
                sample.append({'name': name, 'offer': offer, 'bonus': bonus,
                               'tp': parsed['tp_override'] if parsed['tp_override'] is not None else price})
            return jsonify({'count': len(rows), 'sample': sample, 'signature': signature})
        if request.form.get('signature') != signature:
            return jsonify({'error': 'The supplier list changed. Preview it again before importing.'}), 409
    else:
        f = assembled_file if assembled_file is not None else request.files.get('file')
        if f is None:
            return jsonify({'error': 'No file uploaded'}), 400
        if not f.filename:
            return jsonify({'error': 'Empty filename'}), 400
        ext = os.path.splitext(f.filename)[1].lower()
        if ext not in INVENTORY_FILE_EXTENSIONS:
            return jsonify({'error': 'Only .html, .htm, .csv, .txt files are allowed'}), 400
        f.seek(0, 2)
        size = f.tell()
        f.seek(0)
        if assembled_file is None and size > 4 * 1024 * 1024:  # Legacy upload limit
            return jsonify({'error': 'File too large (max 4 MB)'}), 400

        try:
            html = f.read().decode('utf-8', errors='replace')
        except Exception:
            return jsonify({'error': 'Could not read file'}), 400

        from supplier_showcase import decode_showcase_html
        try:
            html = decode_showcase_html(html)
        except ValueError as error:
            return jsonify({'error': str(error)}), 400
        soup = _get_bs4().BeautifulSoup(html, 'html.parser')
    # A Stock List export describes the shop's own inventory, not a supplier.
    own_stock = (not url and bool(soup.title and re.search(r'\bstock\s+list\b', soup.title.get_text(' ', strip=True), re.I))
                 and any(len(row.find_all('td')) >= 9 for row in soup.find_all('tr', class_='item')))
    uid = session.get('user_id')
    # Vendor (business the file came from) — sent by the import dialog,
    # defaults to the first word of the filename if not provided.
    vendor = (request.form.get('vendor', '') or '').strip()[:50]
    if not vendor:
        vendor = os.path.splitext(f.filename)[0].strip().split(' ')[0][:50]
    if own_stock:
        vendor = 'STOCK'
    # Serialize imports for this account; list numbers describe versions, not identity.
    User.query.filter_by(id=uid).with_for_update().first()
    # Make sure a supplier record exists for this vendor so it can be messaged later.
    if vendor and not own_stock and not url:
        _ensure_supplier(vendor, uid)
    existing_items = Item.query.filter_by(user_id=uid, is_global=False).all()
    def _key(value):
        return re.sub(r'\s+', ' ', value or '').strip().casefold()
    # Prefer an active stocked row, then an active row, then the oldest archived row.
    existing_items.sort(key=lambda i: (not i.is_active, not bool(i.qty), i.id))
    # keyed by (name, vendor) so importing the same item from a different
    # vendor creates a new row instead of overwriting the existing one.
    existing_map = {}
    for item in existing_items:
        existing_map.setdefault((_key(item.name), _key(item.vendor)), item)
    # collect ALL codes (including soft-deleted) to avoid unique constraint violations
    used_codes = {r[0] for r in Item.query.filter_by(user_id=uid).with_entities(Item.code).all()}
    # running counter for new codes
    code_counter = len(used_codes)

    # Global item names — used to detect "kept alongside global" items.
    # When an imported item name matches a global item but the user has no
    # private item with that name yet, we always create a new private item
    # (never modify the global). Both coexist in the user's catalogue.
    global_names = {
        r[0].lower()
        for r in Item.query.filter_by(is_global=True, is_active=True).with_entities(Item.name).all()
    }

    def _next_code():
        nonlocal code_counter
        while True:
            code_counter += 1
            candidate = f'ITM{code_counter:04d}'
            if candidate not in used_codes:
                used_codes.add(candidate)
                return candidate

    def _clean(s):
        return re.sub(r'\s+', ' ', s).strip() if s else ''

    def _num(s):
        m = re.search(r'[-+]?\d+\.?\d*', _clean(s))
        return float(m.group()) if m else 0.0

    added = updated = skipped = alongside_global = 0
    archived = stock_kept = permanently_deleted = preserved = 0
    seen_items = set()
    supplier_map = {}
    for item in existing_items:
        if item.vendor_code:
            supplier_map.setdefault((_key(item.vendor), _key(item.vendor_code)), item)
    def _upsert(name, tp, retail, disc_pct, bonus, tax_pct, rate_source='', stock_qty=0, vendor_code=''):
        nonlocal added, updated, skipped, alongside_global
        original_name = name.strip()
        name = _clean(name)
        if not name:
            skipped += 1
            return
        key = (_key(name), _key(vendor))
        supplier_key = (_key(vendor), _key(vendor_code))
        item = supplier_map.get(supplier_key) if vendor_code else existing_map.get(key)
        legacy = existing_map.get(key)
        if not item and vendor_code and legacy and not legacy.vendor_code:
            item = legacy
        if item:
            # Update the user's existing private item
            if disc_pct is not None:
                item.tp = tp
                item.retail_price = retail
                item.discount_pct = disc_pct
                item.tax_pct = tax_pct
            item.bonus_text = bonus
            item.rate_source = rate_source or None
            item.is_active = True
            if vendor:
                item.vendor = vendor
            # STOCK files are complete snapshots: zero is a real quantity
            # and must replace the previous value. Supplier offers, by contrast,
            # must not overwrite shop stock with their usually-zero quantity.
            if own_stock or stock_qty > 0:
                item.qty = stock_qty
            updated += 1
        else:
            # Create a new private item for this user.
            # If a global item with the same name exists, we still create the
            # private copy — both will coexist in the user's catalogue.
            item = Item(
                user_id=uid, is_global=False,
                code=_next_code(), name=name,
                retail_price=retail or 0, tp=tp or 0,
                discount_pct=disc_pct or 0, bonus_text=bonus,
                tax_pct=tax_pct, qty=stock_qty or 0,
                rate_source=rate_source or None,
                vendor=vendor or None,
            )
            db.session.add(item)
            existing_map[key] = item  # prevent dupes within same file
            if name.lower() in global_names:
                alongside_global += 1
            added += 1

        seen_items.add(id(item))
        item.name = original_name
        item.vendor_code = vendor_code or None
        item.vendor_name = original_name
        item.vendor_list_no = vendor_list_no or None
        item.vendor_discount_pct = disc_pct
        if vendor_code:
            supplier_map[supplier_key] = item

    try:
        visible = soup.get_text(' ', strip=True)
        list_match = re.search(r'List\s*No\s*:?\s*([A-Za-z0-9+/_-]+)', visible, re.I)
        vendor_list_no = list_match.group(1) if list_match else ''

        new_rows = soup.find_all('tr', class_='item-row')
        if new_rows:
            # Format A: new_pattern — data-tp / data-disc / data-tax attributes
            for row in new_rows:
                tds = row.find_all('td')
                if len(tds) < 2:
                    raise ValueError('Incomplete item row; the previous catalogue was kept')
                name = tds[1].get_text().strip()
                tp = float(row.get('data-tp', 0) or 0)
                disc_pct = float(row.get('data-disc', 0) or 0)
                bonus = _clean(row.get('data-bonus', '') or '')
                tax_pct = float(row.get('data-tax', 0) or 0)
                rate_source = _clean(row.get('data-source', '') or '')
                retail = round(tp / 0.85, 2) if tp > 0 else 0
                _upsert(name, tp, retail, disc_pct, bonus, tax_pct, rate_source,
                        vendor_code=tds[0].get_text().strip())
        else:
            # Format B/C: classic HTM — <tr class="item">
            # STOCK (9 cols): SR# | Code | Name | Disc% | TP | Box | Pcs | Cost | Amt
            # CASH  (6 cols): Code | Name | Order | Offer | Bonus | T.P.
            for row in soup.find_all('tr', class_='item'):
                tds = row.find_all('td')
                if len(tds) < 4:
                    # Stock exports also mark separator/total footer rows as items.
                    # Skip only recognized spanning footers, not broken item data.
                    text = row.get_text(' ', strip=True)
                    stock_footer = (own_stock and any(td.has_attr('colspan') for td in tds)
                                    and ((not text and row.find('hr') is not None)
                                         or re.fullmatch(r'Total\s+Items\s*:\s*\d+', text, re.I)))
                    if stock_footer:
                        continue
                    raise ValueError('Incomplete item row; the previous catalogue was kept')
                if len(tds) >= 8:
                    name     = tds[2].get_text().strip()
                    parsed   = _parse_offer_cell(tds[3].get_text())
                    fallback_tp = _num(tds[4].get_text())
                    bonus    = ''
                    stock_qty = _num(tds[5].get_text()) if len(tds) >= 9 else 0
                else:
                    name     = tds[1].get_text().strip()
                    parsed   = _parse_offer_cell(tds[3].get_text())
                    bonus    = _clean(tds[4].get_text()) if len(tds) > 4 else ''
                    # 7-col layout: Code | Name | Order | Offer | Bonus | T.P | Tax
                    # TP is the second-to-last cell; last cell is Tax (often 0.00).
                    if len(tds) == 7:
                        fallback_tp = _num(tds[5].get_text()) or _num(tds[6].get_text())
                    else:
                        fallback_tp = _num(tds[-1].get_text())
                    stock_qty = 0

                disc_pct     = parsed['disc_pct']
                tp_override  = parsed['tp_override']
                rate_source  = parsed['rate_source']
                tp = tp_override if tp_override is not None else fallback_tp
                retail = round(tp / 0.85, 2) if tp and tp > 0 else 0
                _upsert(name, tp, retail, disc_pct, bonus, tax_pct=0,
                        rate_source=rate_source, stock_qty=stock_qty,
                        vendor_code=(tds[1 if len(tds) >= 8 else 0].get_text().strip()
                                     if len(tds) >= 6 else ''))

        if not seen_items:
            raise ValueError('No valid items found; the previous catalogue was kept')
        if skipped:
            raise ValueError('Some item rows are invalid; the previous catalogue was kept')
        if own_stock:
            # A STOCK export is the shop's current private stock catalogue.
            # Archive only previously imported STOCK rows missing from this
            # complete snapshot. Keep item IDs, quantities and historical
            # invoice/purchase references intact; never touch vendor/global rows.
            for item in existing_items:
                if (_key(item.vendor) != 'stock' or id(item) in seen_items
                        or not item.is_active or not (item.vendor_code or item.vendor_list_no)):
                    continue
                if item.qty:
                    stock_kept += 1
                item.is_active = False
                archived += 1
        elif _key(vendor) != 'stock':
            # Supplier imports replace only that supplier's imported offers.
            # Historical lines and IDs stay intact. Never hide manual entries.
            for item in existing_items:
                if (_key(item.vendor) != _key(vendor) or id(item) in seen_items
                        or not item.is_active or not (item.vendor_code or item.vendor_list_no)):
                    continue
                if item.qty:
                    # Retain the stock quantity and its item ID, but the old
                    # supplier offer must no longer be available for billing.
                    stock_kept += 1
                item.is_active = False
                archived += 1
            # Delete only unreferenced, zero-stock supplier offers. Invoice and
            # purchase snapshots retain their original historical values; any
            # linked item IDs must remain intact for editing and reporting.
            from models import InvoiceLine, PurchaseLine, UserItemDiscount, UserItemOverride
            for item in existing_items:
                if (_key(item.vendor) != _key(vendor) or id(item) in seen_items
                        or item.is_active or item.qty
                        or not (item.vendor_code or item.vendor_list_no)):
                    continue
                linked = (db.session.query(InvoiceLine.id).filter_by(item_id=item.id).first()
                          or db.session.query(PurchaseLine.id).filter_by(item_id=item.id).first()
                          or db.session.query(UserItemDiscount.id).filter_by(item_id=item.id).first()
                          or db.session.query(UserItemOverride.id).filter_by(item_id=item.id).first())
                if linked:
                    preserved += 1
                else:
                    db.session.delete(item)
                    permanently_deleted += 1
        result = {'added': added, 'updated': updated, 'skipped': skipped,
                  'alongside_global': alongside_global, 'own_stock': own_stock,
                  'archived': archived, 'stock_kept': stock_kept,
                  'permanently_deleted': permanently_deleted, 'preserved': preserved}
        if completed_upload is not None:
            completed_upload.data = b''
            completed_upload.result = result
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Import failed: {str(e)}'}), 500

    return jsonify(result)


# ── Customers API ─────────────────────────────────────────────────────────────

@app.route('/api/customers', methods=['GET'])
def get_customers():
    uid = session.get('user_id')
    if not uid:
        return jsonify([])
    q = request.args.get('q', '').strip()
    query = Customer.query.filter_by(is_active=True, user_id=uid)
    if q:
        query = query.filter(
            (Customer.name.ilike(f'{q}%')) | (Customer.phone.ilike(f'%{q}%'))
            | (Customer.code.ilike(f'%{q}%'))
        )
    customers = query.order_by(Customer.name).all()
    result = []
    for c in customers:
        d = c.to_dict()
        # Unified balance: opening + unpaid invoices - payments
        d['outstanding'] = customer_balance(c.id, uid)
        result.append(d)
    return jsonify(result)

@app.route('/api/customers', methods=['POST'])
def add_customer():
    uid = session.get('user_id')
    if uid and not User.query.get(uid).perm_customers:
        return jsonify({'error': 'You have been locked for this action. Contact your Admin.', 'locked': True}), 403
    data = request.get_json()
    name = data.get('name', '').strip()
    if not name:
        return jsonify({'error': 'Name required'}), 400
    c = Customer(
        user_id=session.get('user_id'),
        code=_next_entity_code(Customer, 'CUST', uid),
        name=name,
        phone=data.get('phone', '').strip(),
        whatsapp=data.get('whatsapp', '').strip(),
        address=data.get('address', '').strip(),
        credit_limit=float(data.get('credit_limit', 0) or 0),
        opening_balance=float(data.get('opening_balance', 0) or 0),
        notes=data.get('notes', '').strip(),
    )
    db.session.add(c)
    db.session.commit()
    return jsonify(c.to_dict()), 201

@app.route('/api/customers/<int:cid>', methods=['PUT'])
def update_customer(cid):
    c = Customer.query.get_or_404(cid)
    uid = session.get('user_id')
    if not uid or c.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    data = request.get_json()
    if 'name' in data:       c.name         = data['name'].strip()
    if 'phone' in data:      c.phone        = data['phone'].strip()
    if 'whatsapp' in data:   c.whatsapp     = data['whatsapp'].strip()
    if 'address' in data:    c.address      = data['address'].strip()
    if 'credit_limit' in data: c.credit_limit = float(data['credit_limit'] or 0)
    if 'opening_balance' in data: c.opening_balance = float(data['opening_balance'] or 0)
    if 'notes' in data:      c.notes        = data['notes'].strip()
    # Backfill a code for legacy customers that don't have one yet
    if not c.code:
        c.code = _next_entity_code(Customer, 'CUST', c.user_id)
    db.session.commit()
    return jsonify(c.to_dict())

@app.route('/api/customers/<int:cid>', methods=['DELETE'])
def delete_customer(cid):
    c = Customer.query.get_or_404(cid)
    uid = session.get('user_id')
    if not uid or c.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    c.is_active = False
    db.session.commit()
    return jsonify({'success': True})



# ── POS backup synchronization ────────────────────────────────────────────────
def _dbf_rows(raw):
    """Minimal dBase III/IV reader for legacy POS backup files."""
    import struct
    if len(raw) < 33:
        return []
    count = struct.unpack('<I', raw[4:8])[0]
    header_len = struct.unpack('<H', raw[8:10])[0]
    record_len = struct.unpack('<H', raw[10:12])[0]
    fields=[]; pos=32
    while pos+32 <= header_len and raw[pos] != 0x0d:
        fd=raw[pos:pos+32]
        name=fd[:11].split(b'\0',1)[0].decode('latin1','ignore').strip()
        fields.append((name, chr(fd[11]), fd[16], fd[17]))
        pos += 32
    out=[]
    for n in range(count):
        rec=raw[header_len+n*record_len:header_len+(n+1)*record_len]
        if len(rec)<record_len or rec[:1]==b'*':
            continue
        p=1; row={}
        for name,typ,size,dec in fields:
            s=rec[p:p+size].decode('latin1','ignore').strip(); p+=size
            row[name]=s
        out.append(row)
    return out

def _pos_num(v):
    try: return float(str(v or '').strip() or 0)
    except (ValueError,TypeError): return 0.0

def _pos_key(v):
    return re.sub(r'[^A-Z0-9]+',' ',str(v or '').upper()).strip()

def _zip_dbf(zf, wanted):
    wanted=wanted.upper()
    for name in zf.namelist():
        base=os.path.basename(name).replace('\xa0',' ').strip().upper()
        if base==wanted:
            return _dbf_rows(zf.read(name))
    return []

def _pos_stock_from_ledger(items, ledger):
    if not ledger:
        raise ValueError('Current stock ledger OPSRB.DBF is missing')
    def key(value):
        return str(value or '').strip().lstrip('0') or '0'
    def num(value):
        try:
            result = Decimal(str(value or '0').strip().replace(',', '') or '0')
        except Exception:
            raise ValueError('Invalid POS stock quantity')
        if not result.is_finite():
            raise ValueError('Invalid POS stock quantity')
        return result
    balances = {}
    for row in ledger:
        if str(row.get('MODE') or '').strip().upper() not in ('', 'I'):
            continue
        if num(row.get('RQTY')) != 0:
            raise ValueError('Stock adjustments require verification')
        code = key(row.get('CODE'))
        balances[code] = balances.get(code, Decimal(0)) + num(row.get('OQTY')) + num(row.get('PQTY')) - num(row.get('SQTY')) + num(row.get('IN')) - num(row.get('OUT'))
    output = []
    for row in items:
        if str(row.get('MODE') or '').strip().upper() != 'I':
            continue
        code = key(row.get('CODE'))
        if code not in balances:
            raise ValueError('Stock ledger is incomplete')
        pack = num(row.get('PKQTY'))
        if pack <= 0:
            raise ValueError('Invalid POS packing quantity')
        qty = round(balances[code] / pack, 3)
        if qty <= 0 and num(row.get('TDBAL')) <= 0:
            continue
        output.append(dict(row, TDBAL=str(qty), _UPDATE_ONLY=qty <= 0))
    return output

def _pos_suppliers_from_mast(rows):
    suppliers = []
    for row in rows:
        if str(row.get('MODE') or '').strip().upper() != 'S':
            continue
        code = str(row.get('CODE') if row.get('CODE') is not None else '').strip()
        name = str(row.get('NAME') or '').strip()
        balance = str(row.get('TDBAL') if row.get('TDBAL') is not None else '').strip().replace(',', '')
        try:
            valid = Decimal(balance).is_finite()
        except Exception:
            valid = False
        if not code or not name or not valid:
            raise ValueError('Invalid supplier code, name or balance in MAST.DBF')
        suppliers.append({'CODE': code, 'NAME': name, '_PAYABLE': balance})
    return suppliers

def _pos_customers_from_mast(rows):
    """Map only current customer accounts into the existing batch contract."""
    customers = []
    for row in rows:
        if str(row.get('MODE') or '').strip().upper() != 'C':
            continue
        code = str(row.get('CODE') if row.get('CODE') is not None else '').strip()
        name = str(row.get('NAME') or '').strip()
        balance = str(row.get('TDBAL') if row.get('TDBAL') is not None else '').strip().replace(',', '')
        try:
            valid_balance = Decimal(balance).is_finite()
        except Exception:
            valid_balance = False
        if not code or not name or not valid_balance:
            raise ValueError('Invalid customer code, name or balance in MAST.DBF')
        customers.append({'CCOD': code, 'CNM': name, 'TOTRCV': balance})
    return customers

def _parse_demand_pdf_table(page_text):
    """Read Anas row text and MedList's selectable, cell-per-line PDF tables."""
    lines = [re.sub(r'\s+', ' ', line).strip() for line in page_text.splitlines()]
    row_re = re.compile(
        r'^(\d{1,6})\s+(.+?)\s+(\d+)\s+'
        r'([\d,]+(?:\.\d+)?)\s+(.+?)\s+([\d,]+(?:\.\d+)?)$'
    )
    money_re = re.compile(r'^[\d,]+(?:\.\d+)?$')

    def row(code, name, qty, tp, discount):
        match = re.match(r'^(\d+(?:\.\d+)?)\s*%?', discount)
        return {
            'code': code, 'name': name, 'qty': qty,
            'tp': float(tp.replace(',', '')),
            'discount_pct': float(match.group(1)) if match else None,
            'retail': None, 'box': '', 'pcs': ''
        }

    rows = []
    for line in lines:
        match = row_re.match(line)
        if match and re.search(r'[A-Za-z]', match.group(2)):
            rows.append(row(match.group(1), match.group(2).strip(),
                            match.group(3), match.group(4), match.group(5)))
    if rows:
        return rows

    # In a ReportLab PDF each table cell can be a separate extracted line.
    # Require the column header before interpreting a run of numeric cells.
    expected = ['Code', 'Item', 'Qty', 'TP', 'Disc%']
    for start in range(len(lines)):
        if lines[start:start + 5] != expected:
            continue
        headers = expected[:]
        cursor = start + 5
        for optional in ('Bonus', 'Tax'):
            if cursor < len(lines) and lines[cursor] == optional:
                headers.append(optional)
                cursor += 1
        if cursor >= len(lines) or lines[cursor] != 'Net':
            continue
        headers.append('Net')
        cursor += 1
        while cursor + len(headers) <= len(lines):
            if lines[cursor].lower().startswith('total items'):
                break
            cells = lines[cursor:cursor + len(headers)]
            data = dict(zip(headers, cells))
            if (re.fullmatch(r'\d{1,6}', data['Code'])
                    and re.search(r'[A-Za-z]', data['Item'])
                    and re.fullmatch(r'\d+', data['Qty'])
                    and money_re.fullmatch(data['TP'])
                    and money_re.fullmatch(data['Net'])):
                rows.append(row(data['Code'], data['Item'], data['Qty'],
                                data['TP'], data['Disc%']))
                cursor += len(headers)
            else:
                cursor += 1
        break
    return rows


@app.route('/api/demand/pdf-text', methods=['POST'])
def demand_pdf_text():
    """Extract demand rows from selectable-text PDFs for Demand Search."""
    upload = request.files.get('file')
    if not upload or not (upload.filename or '').lower().endswith('.pdf'):
        return jsonify({'error': 'Select a PDF demand file'}), 400
    raw = upload.read()
    if not raw:
        return jsonify({'error': 'The PDF is empty'}), 400
    if len(raw) > 8 * 1024 * 1024:
        return jsonify({'error': 'Maximum PDF size is 8 MB'}), 413
    try:
        PdfReader = _import_module('PyPDF2').PdfReader
        reader = PdfReader(io.BytesIO(raw))
        if len(reader.pages) > 100:
            return jsonify({'error': 'PDF has too many pages (maximum 100)'}), 413
        pages = []
        rows = []
        for page in reader.pages:
            page_text = page.extract_text() or ''
            if page_text.strip():
                pages.append(page_text)
            rows.extend(_parse_demand_pdf_table(page_text))
        text = '\n'.join(f"{row['name']} ({row['qty']})" for row in rows).strip() if rows else '\n'.join(pages).strip()
    except Exception:
        return jsonify({'error': 'Could not read this PDF'}), 400
    if not text:
        return jsonify({'error': 'No selectable text was found in this PDF. Scanned/image-only PDFs are not supported yet.'}), 400
    return jsonify({'text': text, 'rows': rows, 'pages': len(reader.pages), 'items': len(rows)})

def _supplier_cleanup_candidate(supplier, companies, current_names, linked_ids, linked_names):
    name_key = _pos_key(supplier.name)
    if name_key in current_names or not supplier.is_active:
        return None
    marker = re.fullmatch(r'POS supplier code: (.+)', (supplier.notes or '').strip())
    if not marker or (name_key, marker.group(1).strip()) not in companies:
        return None
    reasons = []
    if supplier.phone or supplier.address:
        reasons.append('saved contact details')
    if _pos_num(supplier.balance) or _pos_num(supplier.opening_balance):
        reasons.append('nonzero balance')
    if supplier.id in linked_ids or name_key in linked_names:
        reasons.append('linked business records')
    return {'id': supplier.id, 'name': supplier.name, 'code': supplier.code,
            'protected_reasons': reasons}

def _supplier_cleanup_links(uid):
    purchases = Purchase.query.filter_by(user_id=uid).all()
    payments = SupplierPayment.query.filter_by(user_id=uid).all()
    linked_ids = {row.supplier_id for row in purchases + payments if row.supplier_id}
    linked_names = {_pos_key(row.supplier_name) for row in purchases if row.supplier_name}
    linked_names.update(_pos_key(row.billing_name) for row in payments if row.billing_name)
    linked_names.update(_pos_key(row.vendor) for row in Item.query.filter_by(user_id=uid).all() if row.vendor)
    return linked_ids, linked_names


def _supplier_cleanup_signer():
    from itsdangerous import URLSafeTimedSerializer
    return URLSafeTimedSerializer(app.secret_key, salt='pos-supplier-cleanup')

@app.route('/api/pos-backup/supplier-cleanup-preview', methods=['POST'])
def supplier_cleanup_preview():
    """Read-only review; never deletes or deactivates accounts."""
    uid = session.get('user_id')
    if not uid or session.get('is_guest'):
        return jsonify({'error': 'Registered account required'}), 403
    data = request.get_json(silent=True) or {}
    companies = data.get('companies') or []
    current = data.get('suppliers') or []
    if not isinstance(companies, list) or not isinstance(current, list) or not current or len(companies) > 2000 or len(current) > 2000:
        return jsonify({'error': 'Invalid supplier preview data'}), 400
    if any(not isinstance(row, dict) for row in companies + current):
        return jsonify({'error': 'Invalid supplier preview rows'}), 400
    company_keys = {(_pos_key(row.get('NAME')), str(row.get('CODE') or '').strip()) for row in companies}
    current_names = {_pos_key(row.get('NAME')) for row in current}
    try:
        linked_ids, linked_names = _supplier_cleanup_links(uid)
        candidates = []
        for supplier in Supplier.query.filter_by(user_id=uid).order_by(Supplier.name).all():
            candidate = _supplier_cleanup_candidate(supplier, company_keys, current_names, linked_ids, linked_names)
            if candidate:
                candidates.append(candidate)
        eligible = [row['id'] for row in candidates if not row['protected_reasons']]
        token = _supplier_cleanup_signer().dumps({'uid': uid, 'ids': eligible,
            'companies': sorted(company_keys), 'current_names': sorted(current_names)}) if eligible else None
        return jsonify({'candidates': candidates, 'preview_only': True,
                        'cleanup_token': token, 'eligible_count': len(eligible)})
    except Exception as exc:
        db.session.rollback()
        app.logger.exception('POS supplier cleanup preview failed for user %s', uid)
        return jsonify({
            'error': 'Supplier preview database check failed: %s: %s' % (
                type(exc).__name__, str(exc)
            )
        }), 500

@app.route('/api/pos-backup/supplier-cleanup', methods=['POST'])
def supplier_cleanup():
    uid = session.get('user_id')
    if not uid or session.get('is_guest'):
        return jsonify({'error': 'Registered account required'}), 403
    data = request.get_json(silent=True) or {}
    if data.get('confirmed') is not True:
        return jsonify({'error': 'Confirm the cleanup first'}), 400
    from itsdangerous import BadSignature, SignatureExpired
    try:
        review = _supplier_cleanup_signer().loads(data.get('cleanup_token') or '', max_age=600)
    except (BadSignature, SignatureExpired):
        return jsonify({'error': 'Preview expired or invalid. Preview the suppliers again.'}), 400
    if review.get('uid') != uid:
        return jsonify({'error': 'Access denied'}), 403
    company_keys = {tuple(row) for row in review['companies']}
    current_names = set(review['current_names'])
    # Lock account rows and recheck contacts, balances and references at confirmation.
    suppliers = Supplier.query.filter_by(user_id=uid).filter(Supplier.id.in_(review['ids'])).with_for_update().all()
    linked_ids, linked_names = _supplier_cleanup_links(uid)
    removed = 0
    for supplier in suppliers:
        candidate = _supplier_cleanup_candidate(supplier, company_keys, current_names, linked_ids, linked_names)
        if candidate and not candidate['protected_reasons']:
            supplier.is_active = False
            removed += 1
    db.session.commit()
    return jsonify({'success': True, 'removed': removed,
                    'skipped': len(review['ids']) - removed})

@app.route('/api/pos-backup/import-batch', methods=['POST'])
def import_pos_backup_batch():
    """Synchronize one small locally-extracted POS batch."""
    uid=session.get('user_id')
    if not uid or session.get('is_guest'):
        return jsonify({'error':'Registered account required'}),403
    data=request.get_json(silent=True) or {}
    kind=str(data.get('kind') or '').lower()
    rows=data.get('rows') or []
    if kind not in ('customers','suppliers','items') or not isinstance(rows,list):
        return jsonify({'error':'Invalid POS import batch'}),400
    if len(rows)>250:
        return jsonify({'error':'POS import batch is too large'}),413
    payload={'customers':[],'suppliers':[],'items':[],'purchases':[],'sopen':[]}
    payload[kind]=rows
    request.environ['billmate.pos_import_payload']=payload
    return import_pos_backup()

@app.route('/api/pos-backup/import', methods=['POST'])
@app.route('/api/pos-backup/import-records', methods=['POST'])
def import_pos_backup():
    """Upsert POS customers/suppliers/stock. POS wins only for records present in backup."""
    uid=session.get('user_id')
    if not uid or session.get('is_guest'):
        return jsonify({'error':'Registered account required'}),403
    staged=request.environ.get('billmate.pos_import_payload')
    if staged is not None:
        data=staged
    elif request.path.endswith('/import-records'):
        data=request.get_json(silent=True) or {}
    else:
        data=None
    if data is not None:
        customers=data.get('customers') or []
        suppliers=data.get('suppliers') or []
        items=data.get('items') or []
        purchases=data.get('purchases') or []
        sopen=data.get('sopen') or []
        if sum(len(x) for x in (customers,suppliers,items,purchases,sopen)) > 60000:
            return jsonify({'error':'POS backup contains too many records'}),413
    else:
        # Legacy small-ZIP path. Large backups should be extracted in the browser
        # and posted to /api/pos-backup/import-records so Vercel never receives the ZIP.
        upload=request.files.get('backup')
        if not upload or not (upload.filename or '').lower().endswith('.zip'):
            return jsonify({'error':'Select the original POS backup ZIP file'}),400
        raw=upload.read()
        if len(raw)>16*1024*1024:
            return jsonify({'error':'Backup ZIP is too large'}),413
        try:
            zf=zipfile.ZipFile(io.BytesIO(raw))
            customers=_pos_customers_from_mast(_zip_dbf(zf,'MAST.DBF'))
            if not customers:
                return jsonify({'error':'No current customers found in MAST.DBF'}),400
            suppliers=_pos_suppliers_from_mast(_zip_dbf(zf,'MAST.DBF'))
            if not suppliers:
                return jsonify({'error':'No supplier accounts found in MAST.DBF'}),400
            items=_zip_dbf(zf,'ITEM.DBF') or _zip_dbf(zf,'MAST.DBF')
            items=_pos_stock_from_ledger(items,_zip_dbf(zf,'OPSRB.DBF'))
            purchases=[]
            sopen=[]
        except ValueError as exc:
            return jsonify({'error':str(exc)}),400
        except (zipfile.BadZipFile,RuntimeError):
            return jsonify({'error':'Invalid POS backup ZIP'}),400
    if not customers and not suppliers and not items:
        return jsonify({'error':'POS customer, supplier and stock DBF files were not found'}),400

    stats={'customers_created':0,'customers_updated':0,'suppliers_created':0,'suppliers_updated':0,
           'items_created':0,'items_updated':0,'untouched_billmate_records':True}

    # POS customer TOTRCV is authoritative current receivable. Adjust opening so
    # BillMate's own invoice/payment activity does not get added on top of it.
    existing_customers=Customer.query.filter_by(user_id=uid).all()
    cust_by_name={_pos_key(x.name):x for x in existing_customers}
    for r in customers:
        name=(r.get('CNM') or '').strip()
        if not name: continue
        target=round(_pos_num(r.get('TOTRCV')),2)
        obj=cust_by_name.get(_pos_key(name))
        if obj:
            activity=round(customer_balance(obj.id,uid)-float(obj.opening_balance or 0),2)
            obj.opening_balance=round(target-activity,2)
            obj.balance=target; obj.is_active=True
            stats['customers_updated']+=1
        else:
            obj=Customer(user_id=uid,code=_next_entity_code(Customer,'CUST',uid),name=name,
                         opening_balance=target,balance=target,is_active=True,
                         notes=('POS customer code: '+str(r.get('CCOD') or '').strip()))
            db.session.add(obj); db.session.flush()
            cust_by_name[_pos_key(name)]=obj; stats['customers_created']+=1

    # The supplier account's current POS balance is authoritative.
    # Reject unsupported old batches instead of replacing balances with guessed zeroes.
    for row in suppliers:
        try:
            valid = '_PAYABLE' in row and Decimal(str(row['_PAYABLE']).replace(',', '')).is_finite()
        except Exception:
            valid = False
        if not valid:
            db.session.rollback()
            return jsonify({'error':'Supplier balance is missing or invalid; reopen POS Import and try again'}),400
    existing_suppliers=Supplier.query.filter_by(user_id=uid).all()
    sup_by_name={_pos_key(x.name):x for x in existing_suppliers}
    for r in suppliers:
        name=(r.get('NAME') or '').strip()
        if not name: continue
        sc=str(r.get('CODE') or '').strip().lstrip('0') or '0'
        target=round(float(Decimal(str(r['_PAYABLE']).replace(',', ''))),2)
        obj=sup_by_name.get(_pos_key(name))
        if obj:
            activity=round(supplier_balance(obj.id,uid)-float(obj.opening_balance or 0),2)
            obj.opening_balance=round(target-activity,2)
            obj.balance=target; obj.is_active=True
            stats['suppliers_updated']+=1
        else:
            obj=Supplier(user_id=uid,code=_next_entity_code(Supplier,'SUPP',uid),name=name,
                         opening_balance=target,balance=target,is_active=True,
                         notes=('POS supplier code: '+str(r.get('CODE') or '').strip()))
            db.session.add(obj); db.session.flush()
            sup_by_name[_pos_key(name)]=obj; stats['suppliers_created']+=1

    # Stock master: POS values replace matching BillMate values; BillMate-only items remain.
    existing_items=Item.query.filter_by(user_id=uid,is_global=False).all()
    item_by_name={_pos_key(x.name):x for x in existing_items}
    item_by_code={x.code:x for x in existing_items}
    for r in items:
        name=(r.get('NAME') or '').strip(); pos_code=(r.get('CODE') or '').strip()
        if not name or not pos_code or (r.get('MODE') and str(r.get('MODE')).strip().upper()!='I'):
            continue
        retail=_pos_num(r.get('RETAIL')); tp=_pos_num(r.get('TRP1'))
        if retail<=0 and tp<=0: continue
        if retail<=0: retail=round(tp/0.85,2)
        if tp<=0: tp=round(retail*0.85,2)
        qty=_pos_num(r.get('TDBAL'))
        obj=item_by_code.get('POS-'+pos_code) or item_by_name.get(_pos_key(name))
        if r.get('_UPDATE_ONLY'):
            if obj:
                obj.qty=qty
                stats['items_updated']+=1
            continue
        if obj:
            obj.name=name; obj.retail_price=retail; obj.tp=tp; obj.qty=qty
            obj.discount_pct=_pos_num(r.get('LDISC')); obj.tax_pct=_pos_num(r.get('TAX'))
            obj.bonus_text=(r.get('BONUS') or '')[:100]; obj.is_active=True
            stats['items_updated']+=1
        else:
            code='POS-'+pos_code
            if Item.query.filter_by(user_id=uid,code=code).first():
                code=_next_entity_code(Item,'ITM',uid)
            obj=Item(user_id=uid,is_global=False,code=code,name=name,retail_price=retail,tp=tp,
                     qty=qty,discount_pct=_pos_num(r.get('LDISC')),tax_pct=_pos_num(r.get('TAX')),
                     bonus_text=(r.get('BONUS') or '')[:100],is_active=True)
            db.session.add(obj); db.session.flush()
            item_by_name[_pos_key(name)]=obj; stats['items_created']+=1

    db.session.commit()
    stats['customers_total']=stats['customers_created']+stats['customers_updated']
    stats['suppliers_total']=stats['suppliers_created']+stats['suppliers_updated']
    stats['items_total']=stats['items_created']+stats['items_updated']
    return jsonify({'success':True,'message':'POS backup synchronized. BillMate-only records were left untouched.',**stats})


# ── Guest claim endpoint ───────────────────────────────────────────────────────

@app.route('/api/guest/claim-invoice', methods=['POST'])
def guest_claim_invoice():
    """IP-based counter: max 4 invoices per 12 hours for guests."""
    if not session.get('is_guest'):
        return jsonify({'error': 'Not a guest session'}), 403
    ip = get_client_ip()
    now = datetime.utcnow()
    gl = GuestLimit.query.filter_by(ip_address=ip).first()
    if gl:
        if (now - gl.window_start) > timedelta(hours=12):
            gl.invoice_count = 0
            gl.window_start = now
        if gl.invoice_count >= 4:
            return jsonify({'error': 'Guest limit reached (4 invoices per 12 hours). Please register for a free account.'}), 429
        gl.invoice_count += 1
    else:
        gl = GuestLimit(ip_address=ip, invoice_count=1, window_start=now)
        db.session.add(gl)
    db.session.commit()
    return jsonify({'ok': True})


# ── Invoices API ──────────────────────────────────────────────────────────────

def _ensure_item_exists(name, tp, retail_price, tax_pct, discount_pct=0, bonus_text='', user_id=None, preferred_code=''):
    """Auto-create a new manual item, but keep previous-bill items as snapshots."""
    query = Item.query.filter(Item.name.ilike(name), Item.is_active == True)
    if user_id:
        query = query.filter(db.or_(Item.user_id == user_id, Item.is_global == True))
    else:
        query = query.filter(Item.is_global == True)
    existing = query.first()
    if existing:
        return existing
    # An old billed item may have disappeared when a supplier list was replaced.
    # Reusing that invoice snapshot must not create phantom stock or a new catalog row.
    if user_id and (db.session.query(InvoiceLine.id)
            .join(Invoice, Invoice.id == InvoiceLine.invoice_id)
            .filter(Invoice.user_id == user_id,
                    Invoice.status.notin_(['deleted', 'cancelled']),
                    ~Invoice.invoice_number.like('DRAFT-%'),
                    func.lower(InvoiceLine.item_name) == name.lower())
            .first()):
        return None
    requested_code = str(preferred_code or '').strip()[:30]
    code = requested_code if requested_code and not Item.query.filter_by(code=requested_code, user_id=user_id).first() else ''
    if not code:
        count = Item.query.filter_by(is_global=False, user_id=user_id).count()
        code = f'ITM{count + 1:04d}'
        while Item.query.filter_by(code=code, user_id=user_id).first():
            count += 1
            code = f'ITM{count + 1:04d}'
    item = Item(
        user_id=user_id,
        code=code,
        name=name,
        retail_price=round(float(retail_price or 0) or (float(tp) / 0.85), 2),
        tp=float(tp),
        tax_pct=float(tax_pct or 0),
        discount_pct=float(discount_pct or 0),
        bonus_text=bonus_text or '',
    )
    db.session.add(item)
    db.session.flush()
    return item

def _ensure_supplier(name, user_id):
    """Find (case-insensitive) or create a per-user supplier by name. Returns the
    Supplier, or None when name/user is missing. Used so every vendor on an item
    has a real supplier record (with a phone slot) to message later."""
    name = (name or '').strip()
    if not name or not user_id:
        return None
    existing = Supplier.query.filter(
        Supplier.user_id == user_id, Supplier.is_active == True,
        Supplier.name.ilike(name)
    ).first()
    if existing:
        return existing
    s = Supplier(user_id=user_id, name=name)
    db.session.add(s)
    db.session.flush()
    return s

def _adjust_stock(lines, delta):
    """delta = -1 to deduct (on create/update), +1 to restore (on delete/cancel)."""
    # Fetch all referenced items in ONE query instead of one round-trip per line.
    item_ids = {line.item_id for line in lines if line.item_id}
    if not item_ids:
        return
    items = {i.id: i for i in Item.query.filter(Item.id.in_(item_ids)).all()}
    for line in lines:
        item = items.get(line.item_id) if line.item_id else None
        if item:
            item.qty = round(float(item.qty or 0) + delta * float(line.qty), 3)

def next_invoice_number():
    s = get_user_settings()
    prefix = s.invoice_prefix if s and s.invoice_prefix else 'INV'
    # Highest ever-issued number (including cancelled) — numbers are never reused.
    # Use a single indexed MAX query instead of loading every invoice and looping
    # in Python (which got slower as the table grew). Postgres can cast the numeric
    # suffix and take the max in one round-trip.
    pat = f'{prefix}-%'
    try:
        max_num = db.session.query(
            func.max(func.cast(func.split_part(Invoice.invoice_number, '-', 2),
                               db.Integer))
        ).filter(Invoice.invoice_number.like(pat)).scalar()
    except Exception:
        # Fallback (e.g. SQLite locally) — scan only the numbers column
        max_num = 0
        for (numstr,) in Invoice.query.filter(
                Invoice.invoice_number.like(pat)
        ).with_entities(Invoice.invoice_number).all():
            try:
                n = int(str(numstr).split('-')[-1])
                if n > max_num:
                    max_num = n
            except (ValueError, IndexError):
                continue
    return f'{prefix}-{(max_num or 0) + 1:04d}'

def _next_entity_code(model, prefix, uid):
    """Generate the next sequential, never-reused code (e.g. CUST-0001) for the
    given model, scoped to the user. Gap-safe: takes max existing + 1."""
    pat = f'{prefix}-%'
    q = model.query
    if uid:
        q = q.filter_by(user_id=uid)
    max_num = 0
    for (codestr,) in q.filter(model.code.like(pat)).with_entities(model.code).all():
        try:
            n = int(str(codestr).split('-')[-1])
            if n > max_num:
                max_num = n
        except (ValueError, IndexError):
            continue
    return f'{prefix}-{max_num + 1:04d}'

def customer_balance(cust_id, uid=None):
    """Unified customer balance: opening_balance + unpaid invoice amounts - payments.
    'Unpaid invoice amount' = total - amount_paid (cash taken at billing), matching
    the Payments page. Returns a rounded float."""
    c = Customer.query.get(cust_id)
    if not c:
        return 0.0
    opening = float(c.opening_balance or 0)
    net_q = db.session.query(
        func.sum(func.coalesce(Invoice.total, 0) - func.coalesce(Invoice.amount_paid, 0))
    ).filter(Invoice.customer_id == cust_id, Invoice.status.in_(['posted', 'finalised']))
    net = float(net_q.scalar() or 0)
    paid_q = db.session.query(func.sum(CustomerPayment.amount)).filter(
        CustomerPayment.customer_id == cust_id)
    paid = float(paid_q.scalar() or 0)
    return round(opening + net - paid, 2)

def balance_before_invoice(inv):
    """Current customer balance without this invoice's own unpaid amount."""
    if not inv.customer_id:
        return 0.0
    balance = customer_balance(inv.customer_id, inv.user_id)
    if inv.status in ('posted', 'finalised'):
        balance -= float(inv.total or 0) - float(inv.amount_paid or 0)
    return round(balance, 2)

def supplier_balance(sup_id, uid=None):
    """Unified supplier balance: opening_balance + purchases - payments."""
    s = Supplier.query.get(sup_id)
    if not s:
        return 0.0
    opening = float(s.opening_balance or 0)
    net = float(db.session.query(func.sum(Purchase.total_cost)).filter(
        Purchase.supplier_id == sup_id).scalar() or 0)
    paid = float(db.session.query(func.sum(SupplierPayment.amount)).filter(
        SupplierPayment.supplier_id == sup_id).scalar() or 0)
    return round(opening + net - paid, 2)

@app.route('/api/invoices', methods=['GET'])
def get_invoices():
    uid = session.get('user_id')
    if not uid:
        return jsonify({'items': [], 'total': 0, 'offset': 0, 'limit': 100})
    cust_id = request.args.get('customer_id')
    offset = max(0, int(request.args.get('offset', 0)))
    limit = min(max(1, int(request.args.get('limit', 100))), 500)
    query = Invoice.query.filter(Invoice.status != 'deleted').filter_by(user_id=uid)
    target_status = request.args.get('billing_target')
    if target_status in ('draft', 'posted'):
        query = query.filter_by(status=target_status)
        search = request.args.get('q', '').strip()
        if search:
            term = '%' + search.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
            query = query.filter(db.or_(Invoice.invoice_number.ilike(term, escape='\\'),
                                       Invoice.customer_name_snap.ilike(term, escape='\\')))
    else:
        query = query.filter(~Invoice.invoice_number.like('DRAFT-%'))
    query = query.order_by(Invoice.id.desc())
    if cust_id:
        query = query.filter_by(customer_id=int(cust_id)).limit(5)
    else:
        total = query.count()
        query = query.offset(offset).limit(limit)
        invoices = query.all()
        return jsonify({
            'items': [inv.to_dict() for inv in invoices],
            'total': total,
            'offset': offset,
            'limit': limit
        })
    invoices = query.all()
    return jsonify([inv.to_dict() for inv in invoices])

@app.route('/api/invoices', methods=['POST'])
def create_invoice():
    if session.get('is_guest'):
        return jsonify({'error': 'Guest invoices are stored locally in your browser.'}), 403
    if _cfg('invoicing_open', '1') == '0':
        return jsonify({'error': 'You have been locked for this action. Contact your Admin.', 'locked': True}), 403
    uid = session.get('user_id')
    if uid:
        u = User.query.get(uid)
        if u and not u.perm_bill:
            return jsonify({'error': 'You have been locked for this action. Contact your Admin.', 'locked': True}), 403
    data = request.get_json()
    cust_id = data.get('customer_id') or None
    cust_name = (data.get('customer_name') or '').strip() or 'Walk-in'
    if cust_id:
        cust = Customer.query.get(cust_id)
        if not cust or cust.user_id != uid:
            return jsonify({'error': 'Invalid customer'}), 400
    is_auto_draft = data.get('is_auto_draft', False)
    inv = Invoice(
        user_id=session.get('user_id'),
        invoice_number='DRAFT-TMP' if is_auto_draft else next_invoice_number(),
        customer_id=cust_id,
        customer_name_snap=cust_name,
        customer_phone_snap=(data.get('customer_phone') or '').strip()[:30] or None,
        invoice_date=date.today(),
        notes=data.get('notes', '').strip(),
        previous_balance=customer_balance(cust_id, uid) if cust_id else 0,
    )
    db.session.add(inv)
    db.session.flush()  # get inv.id
    if is_auto_draft:
        inv.invoice_number = f'DRAFT-{inv.id}'

    # Batch-load all referenced items in ONE query instead of per-line
    line_list = data.get('lines', [])
    item_ids = {ld.get('item_id') for ld in line_list if ld.get('item_id')}
    items_map = {i.id: i for i in Item.query.filter(Item.id.in_(item_ids)).all()} if item_ids else {}

    for line_data in line_list:
        item = items_map.get(line_data.get('item_id'))
        # Keep unsaved custom lines out of Inventory until the user saves the invoice.
        if not is_auto_draft and not item and line_data.get('item_name', '').strip():
            item = _ensure_item_exists(
                name=line_data['item_name'].strip(),
                tp=float(line_data.get('tp', 0)),
                retail_price=float(line_data.get('retail', 0)),
                tax_pct=float(line_data.get('tax_pct', 0) or 0),
                discount_pct=float(line_data.get('discount_pct', 0) or 0),
                bonus_text=line_data.get('bonus_text', '') or '',
                user_id=session.get('user_id'),
                preferred_code=line_data.get('item_code', ''),
            )
        line = InvoiceLine(
            invoice_id=inv.id,
            item_id=item.id if item else None,
            item_name=line_data.get('item_name', item.name if item else ''),
            item_code=line_data.get('item_code', item.code if item else ''),
            qty=float(line_data.get('qty', 1)),
            tp=float(line_data.get('tp', item.tp if item else 0)),
            discount_pct=float(line_data.get('discount_pct', item.discount_pct if item else 0) or 0),
            bonus_text=line_data.get('bonus_text', '') or '',
            tax_pct=float(line_data.get('tax_pct', item.tax_pct if item else 0) or 0),
            rate_source=(line_data.get('rate_source') or (item.rate_source if item else '') or '').strip()[:50] or None,
            vendor=(line_data.get('vendor') or (item.vendor if item else '') or '').strip()[:50] or None,
            # Do not let empty browser/legacy values erase valid supplier metadata
            # stored on the selected Inventory Item. This also repairs old invoices on save.
            vendor_code=(line_data.get('vendor_code') or (item.vendor_code if item else '') or ''),
            vendor_name=(line_data.get('vendor_name') or (item.vendor_name if item else '') or ''),
            vendor_list_no=(line_data.get('vendor_list_no') or (item.vendor_list_no if item else '') or ''),
            vendor_discount_pct=(line_data.get('vendor_discount_pct')
                                 if line_data.get('vendor_discount_pct') not in (None, '')
                                 else item.vendor_discount_pct if item else None),
        )
        line.calculate_line_net()
        db.session.add(line)

    inv.recalculate_totals()
    inv.discount_amount = float(data.get('discount_amount', 0) or 0)
    inv.total = round(float(inv.subtotal) + float(inv.tax_amount) - inv.discount_amount, 2)

    db.session.flush()
    _adjust_stock(inv.lines, -1)

    # Auto-post in one round trip if requested
    amount_paid = data.get('amount_paid')
    if amount_paid is not None:
        inv.amount_paid = round(float(amount_paid or 0), 2)
        inv.status = 'posted'
        if inv.customer_id:
            c = Customer.query.get(inv.customer_id)
            if c:
                net_due = round(float(inv.total) - inv.amount_paid, 2)
                c.balance = round(float(c.balance or 0) + net_due, 2)

    db.session.commit()
    return jsonify(inv.to_dict()), 201

@app.route('/api/invoices/<int:inv_id>', methods=['GET'])
def get_invoice(inv_id):
    inv = Invoice.query.get_or_404(inv_id)
    uid = session.get('user_id')
    if not uid or inv.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    d = inv.to_dict()
    d['edit_previous_balance'] = balance_before_invoice(inv)
    # Phone: prefer the number saved at billing time, fall back to customer record
    if inv.customer_phone_snap:
        d['customer_phone'] = inv.customer_phone_snap
        d['customer_whatsapp'] = inv.customer_phone_snap
    elif inv.customer_id and inv.customer:
        d['customer_phone'] = inv.customer.phone or ''
        d['customer_whatsapp'] = inv.customer.whatsapp or ''
    return jsonify(d)

@app.route('/api/invoices/<int:inv_id>', methods=['PUT'])
def update_invoice(inv_id):
    if session.get('is_guest'):
        return jsonify({'error': 'Guests cannot update server invoices.'}), 403
    inv = Invoice.query.get_or_404(inv_id)
    uid = session.get('user_id')
    if not uid or inv.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    if inv.status in ('finalised', 'cancelled'):
        label = 'Finalised' if inv.status == 'finalised' else 'Cancelled'
        return jsonify({'error': f'Cannot edit a {label} invoice. Unlock it first from Admin page.'}), 400
    data = request.get_json()

    is_auto_draft = data.get('is_auto_draft', False)
    # Assign real invoice number when explicitly saving (not an auto-draft update)
    if not is_auto_draft and inv.invoice_number.startswith('DRAFT-'):
        inv.invoice_number = next_invoice_number()

    inv.customer_id = data.get('customer_id') or None
    inv.customer_name_snap = (data.get('customer_name') or '').strip() or 'Walk-in'
    inv.customer_phone_snap = (data.get('customer_phone') or '').strip()[:30] or None
    inv.notes = data.get('notes', '').strip()
    inv.discount_amount = float(data.get('discount_amount', 0) or 0)

    # Restore stock for old lines before replacing
    _adjust_stock(inv.lines, +1)
    # Replace all lines
    for line in inv.lines:
        db.session.delete(line)
    db.session.flush()

    for line_data in data.get('lines', []):
        item = Item.query.get(line_data.get('item_id')) if line_data.get('item_id') else None
        # Keep unsaved custom lines out of Inventory until the user saves the invoice.
        if not is_auto_draft and not item and line_data.get('item_name', '').strip():
            item = _ensure_item_exists(
                name=line_data['item_name'].strip(),
                tp=float(line_data.get('tp', 0)),
                retail_price=float(line_data.get('retail', 0)),
                tax_pct=float(line_data.get('tax_pct', 0) or 0),
                discount_pct=float(line_data.get('discount_pct', 0) or 0),
                bonus_text=line_data.get('bonus_text', '') or '',
                user_id=session.get('user_id'),
                preferred_code=line_data.get('item_code', ''),
            )
        line = InvoiceLine(
            invoice_id=inv.id,
            item_id=item.id if item else None,
            item_name=line_data.get('item_name', item.name if item else ''),
            item_code=line_data.get('item_code', item.code if item else ''),
            qty=float(line_data.get('qty', 1)),
            tp=float(line_data.get('tp', item.tp if item else 0)),
            discount_pct=float(line_data.get('discount_pct', 0) or 0),
            bonus_text=line_data.get('bonus_text', '') or '',
            tax_pct=float(line_data.get('tax_pct', 0) or 0),
            rate_source=(line_data.get('rate_source') or (item.rate_source if item else '') or '').strip()[:50] or None,
            vendor=(line_data.get('vendor') or (item.vendor if item else '') or '').strip()[:50] or None,
            # Do not let empty browser/legacy values erase valid supplier metadata
            # stored on the selected Inventory Item. This also repairs old invoices on save.
            vendor_code=(line_data.get('vendor_code') or (item.vendor_code if item else '') or ''),
            vendor_name=(line_data.get('vendor_name') or (item.vendor_name if item else '') or ''),
            vendor_list_no=(line_data.get('vendor_list_no') or (item.vendor_list_no if item else '') or ''),
            vendor_discount_pct=(line_data.get('vendor_discount_pct')
                                 if line_data.get('vendor_discount_pct') not in (None, '')
                                 else item.vendor_discount_pct if item else None),
        )
        line.calculate_line_net()
        db.session.add(line)

    db.session.flush()
    # Flush does not invalidate an already-loaded relationship. Reload the
    # replacement lines before calculating totals and deducting their stock.
    db.session.expire(inv, ['lines'])
    inv.recalculate_totals()
    inv.total = round(float(inv.subtotal) + float(inv.tax_amount) - inv.discount_amount, 2)
    db.session.flush()
    _adjust_stock(inv.lines, -1)

    # Auto-post in one round trip if amount_paid provided
    amount_paid = data.get('amount_paid')
    if amount_paid is not None and not is_auto_draft:
        inv.amount_paid = round(float(amount_paid or 0), 2)
        inv.status = 'posted'
        if inv.invoice_number.startswith('DRAFT-'):
            inv.invoice_number = next_invoice_number()
        if inv.customer_id:
            c = Customer.query.get(inv.customer_id)
            if c:
                net_due = round(float(inv.total) - inv.amount_paid, 2)
                c.balance = round(float(c.balance or 0) + net_due, 2)

    # A draft may have been created before the customer was picked. Refresh the
    # snapshot on explicit save, excluding this invoice when editing a posted one.
    if not is_auto_draft:
        inv.previous_balance = balance_before_invoice(inv)

    db.session.commit()
    return jsonify(inv.to_dict())

@app.route('/api/invoices/<int:inv_id>', methods=['DELETE'])
def delete_invoice(inv_id):
    inv = Invoice.query.get_or_404(inv_id)
    uid = session.get('user_id')
    if not uid or inv.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    if inv.status != 'draft':
        label = {'posted': 'Pending Delivery', 'finalised': 'Finalised', 'cancelled': 'Cancelled'}.get(inv.status, inv.status)
        return jsonify({'error': f'Cannot delete a {label} invoice. Only pending (draft) invoices can be deleted.'}), 400
    _adjust_stock(inv.lines, +1)
    # Auto-drafts (DRAFT-*) were never real — hard delete, no number consumed
    if inv.invoice_number.startswith('DRAFT-'):
        for line in inv.lines:
            db.session.delete(line)
        db.session.delete(inv)
    else:
        inv.status = 'deleted'
    db.session.commit()
    return jsonify({'success': True})

@app.route('/admin')
@app.route('/admin/sales')
def admin_sales():
    return render_template('admin/sales.html')

@app.route('/admin/customers')
def admin_customers():
    return render_template('admin/customers.html')

@app.route('/admin/purchase')
def admin_purchase():
    return render_template('admin/purchase.html')

@app.route('/admin/setup')
def admin_setup():
    return render_template('admin/setup.html')

@app.route('/admin/suppliers')
def admin_suppliers():
    return render_template('admin/suppliers.html')


@app.route('/api/invoices/<int:inv_id>/unpost', methods=['POST'])
def unpost_invoice(inv_id):
    inv = Invoice.query.get_or_404(inv_id)
    uid = session.get('user_id')
    if not uid or inv.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    if inv.status not in ('posted', 'finalised'):
        return jsonify({'error': 'Invoice cannot be unlocked'}), 400
    inv.status = 'draft'
    # Reverse customer balance (only the net due that was added)
    if inv.customer_id:
        c = Customer.query.get(inv.customer_id)
        if c:
            net_due = round(float(inv.total) - float(inv.amount_paid or 0), 2)
            c.balance = round(float(c.balance or 0) - net_due, 2)
    db.session.commit()
    return jsonify(inv.to_dict())

@app.route('/api/invoices/<int:inv_id>/cancel', methods=['POST'])
def cancel_invoice(inv_id):
    inv = Invoice.query.get_or_404(inv_id)
    uid = session.get('user_id')
    if not uid or inv.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    if inv.status in ('cancelled', 'deleted'):
        return jsonify({'error': 'Already cancelled'}), 400
    was_posted = inv.status == 'posted'
    inv.status = 'cancelled'
    if was_posted and inv.customer_id:
        c = Customer.query.get(inv.customer_id)
        if c:
            net_due = round(float(inv.total) - float(inv.amount_paid or 0), 2)
            c.balance = round(float(c.balance or 0) - net_due, 2)
    _adjust_stock(inv.lines, +1)
    db.session.commit()
    return jsonify(inv.to_dict())

@app.route('/api/invoices/<int:inv_id>/finalise', methods=['POST'])
def finalise_invoice(inv_id):
    inv = Invoice.query.get_or_404(inv_id)
    uid = session.get('user_id')
    if not uid or inv.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    if inv.status != 'posted':
        return jsonify({'error': 'Only Pending Delivery invoices can be finalised'}), 400
    inv.status = 'finalised'
    db.session.commit()
    return jsonify(inv.to_dict())

@app.route('/api/invoices/<int:inv_id>/post', methods=['POST'])
def post_invoice(inv_id):
    inv = Invoice.query.get_or_404(inv_id)
    uid = session.get('user_id')
    if not uid or inv.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    if inv.status in ('posted', 'finalised', 'cancelled'):
        return jsonify({'error': 'Invoice is already saved or finalised'}), 400
    data = request.get_json(silent=True) or {}
    inv.previous_balance = balance_before_invoice(inv)
    amount_paid = round(float(data.get('amount_paid', 0) or 0), 2)
    inv.amount_paid = amount_paid
    inv.status = 'posted'
    if inv.invoice_number.startswith('DRAFT-'):
        inv.invoice_number = next_invoice_number()
    # Update customer balance: only net due (total - amount paid at billing)
    if inv.customer_id:
        c = Customer.query.get(inv.customer_id)
        if c:
            net_due = round(float(inv.total) - amount_paid, 2)
            c.balance = round(float(c.balance or 0) + net_due, 2)
    db.session.commit()
    return jsonify(inv.to_dict())


# ── Payments API ─────────────────────────────────────────────────────────────

@app.route('/api/payments/customers', methods=['GET'])
def get_customers_with_balance():
    uid = session.get('user_id')
    q = request.args.get('q', '').strip()
    query = Customer.query.filter_by(is_active=True)
    if uid:
        query = query.filter_by(user_id=uid)
    if q:
        query = query.filter(
            (Customer.name.ilike(f'%{q}%')) | (Customer.phone.ilike(f'%{q}%'))
            | (Customer.code.ilike(f'%{q}%'))
        )
    customers = query.order_by(Customer.name).all()
    result = []
    for c in customers:
        d = c.to_dict()
        d['balance'] = customer_balance(c.id, uid)   # unified: opening + unpaid - payments
        result.append(d)
    return jsonify(result)


@app.route('/api/payments/billing-customers', methods=['GET'])
def get_billing_customers():
    """Return distinct named walk-in customers from invoices (typed name, no customer record).
    Balance = sum(invoice.total - invoice.amount_paid) - sum(CustomerPayment.amount for this name)
    so cash already received at billing is not double-counted."""
    uid = session.get('user_id')
    # total_billed = net due after subtracting cash already received at billing time
    query = db.session.query(
        Invoice.customer_name_snap,
        func.sum(func.coalesce(Invoice.total, 0) - func.coalesce(Invoice.amount_paid, 0)).label('total_net')
    ).filter(
        Invoice.customer_id.is_(None),
        Invoice.customer_name_snap.isnot(None),
        Invoice.customer_name_snap != '',
        Invoice.customer_name_snap != 'Walk-in',
        Invoice.status.in_(['posted', 'finalised'])
    )
    if uid:
        query = query.filter(Invoice.user_id == uid)
    q = request.args.get('q', '').strip()
    if q:
        query = query.filter(Invoice.customer_name_snap.ilike(f'%{q}%'))
    rows = query.group_by(Invoice.customer_name_snap).order_by(Invoice.customer_name_snap).all()
    result = []
    for name, total_net in rows:
        paid_q = db.session.query(func.sum(CustomerPayment.amount)).filter(
            CustomerPayment.billing_name == name,
            CustomerPayment.customer_id.is_(None)
        )
        if uid:
            paid_q = paid_q.filter(CustomerPayment.user_id == uid)
        total_paid = float(paid_q.scalar() or 0)
        net = round(float(total_net or 0), 2)
        result.append({
            'billing_name': name,
            'total_billed': net,
            'total_paid': round(total_paid, 2),
            'balance': round(net - total_paid, 2),
        })
    return jsonify(result)


@app.route('/api/payments/customer', methods=['POST'])
def add_customer_payment():
    uid = session.get('user_id')
    data = request.get_json()
    cid = data.get('customer_id')  # may be None for walk-in or billing-name
    billing_name = data.get('billing_name', '').strip() or None
    amount = round(float(data.get('amount', 0) or 0), 2)
    if amount <= 0:
        return jsonify({'error': 'Positive amount required'}), 400
    c = None
    if cid:
        c = Customer.query.get_or_404(cid)
        if not uid or c.user_id != uid:
            return jsonify({'error': 'Access denied'}), 403
    pmt = CustomerPayment(
        user_id=uid,
        customer_id=cid if cid else None,
        billing_name=billing_name,
        amount=amount,
        payment_date=date.fromisoformat(data['payment_date']) if data.get('payment_date') else date.today(),
        notes=data.get('notes', '').strip(),
    )
    db.session.add(pmt)
    if c:
        c.balance = round(float(c.balance or 0) - amount, 2)
    db.session.commit()
    return jsonify(pmt.to_dict()), 201


@app.route('/api/payments/customer/<int:pid>', methods=['DELETE'])
def delete_customer_payment(pid):
    uid = session.get('user_id')
    pmt = CustomerPayment.query.get_or_404(pid)
    if not uid or pmt.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    if pmt.customer_id:
        c = Customer.query.get(pmt.customer_id)
        if c:
            c.balance = round(float(c.balance or 0) + float(pmt.amount), 2)
    db.session.delete(pmt)
    db.session.commit()
    return jsonify({'success': True})


@app.route('/api/payments/customer-history', methods=['GET'])
def get_customer_payment_history():
    uid = session.get('user_id')
    cid_raw = request.args.get('customer_id', '')
    bname = request.args.get('billing_name', '').strip()
    query = CustomerPayment.query
    if uid:
        query = query.filter_by(user_id=uid)
    if bname:
        # History for a named billing customer (no customer record)
        query = query.filter(CustomerPayment.billing_name == bname, CustomerPayment.customer_id.is_(None))
    elif cid_raw == 'walkin':
        # True walk-ins: no customer_id and no billing_name
        query = query.filter(CustomerPayment.customer_id.is_(None), CustomerPayment.billing_name.is_(None))
    elif cid_raw:
        query = query.filter_by(customer_id=int(cid_raw))
    payments = query.order_by(CustomerPayment.payment_date.desc(), CustomerPayment.id.desc()).limit(100).all()
    return jsonify([p.to_dict() for p in payments])


@app.route('/api/payments/suppliers', methods=['GET'])
def get_suppliers_with_balance():
    uid = session.get('user_id')
    q = request.args.get('q', '').strip()
    query = Supplier.query.filter_by(is_active=True)
    if uid:
        query = query.filter_by(user_id=uid)
    if q:
        query = query.filter(Supplier.name.ilike(f'%{q}%') | Supplier.code.ilike(f'%{q}%'))
    suppliers = query.order_by(Supplier.name).all()
    result = []
    for s in suppliers:
        d = s.to_dict()
        d['balance'] = supplier_balance(s.id, uid)   # unified: opening + purchases - payments
        result.append(d)
    return jsonify(result)


@app.route('/api/payments/billing-suppliers', methods=['GET'])
def get_billing_suppliers():
    """Return distinct named suppliers from purchases that have no Supplier record."""
    uid = session.get('user_id')
    query = db.session.query(
        Purchase.supplier_name,
        func.sum(Purchase.total_cost).label('total_purchased')
    ).filter(
        Purchase.supplier_id.is_(None),
        Purchase.supplier_name.isnot(None),
        Purchase.supplier_name != '',
        Purchase.supplier_name != 'Counter'
    )
    if uid:
        query = query.filter(Purchase.user_id == uid)
    q = request.args.get('q', '').strip()
    if q:
        query = query.filter(Purchase.supplier_name.ilike(f'%{q}%'))
    rows = query.group_by(Purchase.supplier_name).order_by(Purchase.supplier_name).all()
    result = []
    for name, total_purchased in rows:
        paid_q = db.session.query(func.sum(SupplierPayment.amount)).filter(
            SupplierPayment.billing_name == name,
            SupplierPayment.supplier_id.is_(None)
        )
        if uid:
            paid_q = paid_q.filter(SupplierPayment.user_id == uid)
        total_paid = float(paid_q.scalar() or 0)
        net = round(float(total_purchased or 0), 2)
        result.append({
            'billing_name': name,
            'total_purchased': net,
            'total_paid': round(total_paid, 2),
            'balance': round(net - total_paid, 2),
        })
    return jsonify(result)


@app.route('/api/payments/supplier', methods=['POST'])
def add_supplier_payment():
    uid = session.get('user_id')
    data = request.get_json()
    sid = data.get('supplier_id')
    billing_name = data.get('billing_name', '').strip() or None
    amount = round(float(data.get('amount', 0) or 0), 2)
    if amount <= 0:
        return jsonify({'error': 'Positive amount required'}), 400
    s = None
    if sid:
        s = Supplier.query.get_or_404(sid)
        if not uid or s.user_id != uid:
            return jsonify({'error': 'Access denied'}), 403
    pmt = SupplierPayment(
        user_id=uid,
        supplier_id=sid if sid else None,
        billing_name=billing_name,
        amount=amount,
        payment_date=date.fromisoformat(data['payment_date']) if data.get('payment_date') else date.today(),
        notes=data.get('notes', '').strip(),
    )
    db.session.add(pmt)
    if s:
        s.balance = round(float(s.balance or 0) - amount, 2)
    db.session.commit()
    return jsonify(pmt.to_dict()), 201


@app.route('/api/payments/supplier/<int:pid>', methods=['DELETE'])
def delete_supplier_payment(pid):
    uid = session.get('user_id')
    pmt = SupplierPayment.query.get_or_404(pid)
    if not uid or pmt.user_id != uid:
        return jsonify({'error': 'Access denied'}), 403
    if pmt.supplier_id:
        s = Supplier.query.get(pmt.supplier_id)
        if s:
            s.balance = round(float(s.balance or 0) + float(pmt.amount), 2)
    db.session.delete(pmt)
    db.session.commit()
    return jsonify({'success': True})


@app.route('/api/payments/supplier-history', methods=['GET'])
def get_supplier_payment_history():
    uid = session.get('user_id')
    sid_raw = request.args.get('supplier_id', '')
    bname = request.args.get('billing_name', '').strip()
    query = SupplierPayment.query
    if uid:
        query = query.filter_by(user_id=uid)
    if bname:
        query = query.filter(SupplierPayment.billing_name == bname, SupplierPayment.supplier_id.is_(None))
    elif sid_raw:
        query = query.filter_by(supplier_id=int(sid_raw))
    payments = query.order_by(SupplierPayment.payment_date.desc(), SupplierPayment.id.desc()).limit(100).all()
    return jsonify([p.to_dict() for p in payments])


@app.route('/api/payments/customer-invoices', methods=['GET'])
def get_customer_invoices():
    """Return all posted invoices for a customer with FIFO payment allocation (oldest first)."""
    uid = session.get('user_id')
    cid_raw = request.args.get('customer_id', '').strip()
    bname = request.args.get('billing_name', '').strip()
    if not cid_raw and not bname:
        return jsonify([])
    q = Invoice.query.filter(Invoice.status.in_(['posted', 'finalised']))
    if uid:
        q = q.filter_by(user_id=uid)
    if bname:
        q = q.filter(Invoice.customer_id.is_(None), Invoice.customer_name_snap == bname)
    else:
        q = q.filter_by(customer_id=int(cid_raw))
    invoices = q.order_by(Invoice.invoice_date.asc(), Invoice.id.asc()).all()
    # Total payments received via CustomerPayment records
    pq = db.session.query(func.sum(CustomerPayment.amount))
    if uid:
        pq = pq.filter(CustomerPayment.user_id == uid)
    if bname:
        pq = pq.filter(CustomerPayment.billing_name == bname, CustomerPayment.customer_id.is_(None))
    else:
        pq = pq.filter(CustomerPayment.customer_id == int(cid_raw))
    total_paid = float(pq.scalar() or 0)
    # FIFO: apply payments to oldest invoices first
    pool = round(total_paid, 2)
    result = []
    for inv in invoices:
        net_due = round(float(inv.total or 0) - float(inv.amount_paid or 0), 2)
        if net_due <= 0:
            remaining, pay_status = 0.0, 'paid'
        elif pool >= net_due:
            remaining, pay_status = 0.0, 'paid'
            pool = round(pool - net_due, 2)
        elif pool > 0:
            remaining = round(net_due - pool, 2)
            pay_status = 'partial'
            pool = 0.0
        else:
            remaining, pay_status = net_due, 'unpaid'
        result.append({
            'id': inv.id,
            'invoice_number': inv.invoice_number,
            'invoice_date': inv.invoice_date.isoformat(),
            'total': float(inv.total or 0),
            'amount_paid_at_billing': float(inv.amount_paid or 0),
            'net_due': net_due,
            'remaining': remaining,
            'pay_status': pay_status,
        })
    return jsonify(result)


@app.route('/api/payments/supplier-purchases', methods=['GET'])
def get_supplier_purchases():
    """Return all purchases for a supplier with FIFO payment allocation (oldest first)."""
    uid = session.get('user_id')
    sid_raw = request.args.get('supplier_id', '').strip()
    bname = request.args.get('billing_name', '').strip()
    if not sid_raw and not bname:
        return jsonify([])
    q = Purchase.query
    if uid:
        q = q.filter_by(user_id=uid)
    if bname:
        q = q.filter(Purchase.supplier_id.is_(None), Purchase.supplier_name == bname)
    else:
        q = q.filter_by(supplier_id=int(sid_raw))
    purchases = q.order_by(Purchase.purchase_date.asc(), Purchase.id.asc()).all()
    # Total payments made via SupplierPayment records
    pq = db.session.query(func.sum(SupplierPayment.amount))
    if uid:
        pq = pq.filter(SupplierPayment.user_id == uid)
    if bname:
        pq = pq.filter(SupplierPayment.billing_name == bname, SupplierPayment.supplier_id.is_(None))
    else:
        pq = pq.filter(SupplierPayment.supplier_id == int(sid_raw))
    total_paid = float(pq.scalar() or 0)
    # FIFO: apply payments to oldest purchases first
    pool = round(total_paid, 2)
    result = []
    for p in purchases:
        cost = round(float(p.total_cost or 0), 2)
        if cost <= 0:
            remaining, pay_status = 0.0, 'paid'
        elif pool >= cost:
            remaining, pay_status = 0.0, 'paid'
            pool = round(pool - cost, 2)
        elif pool > 0:
            remaining = round(cost - pool, 2)
            pay_status = 'partial'
            pool = 0.0
        else:
            remaining, pay_status = cost, 'unpaid'
        result.append({
            'id': p.id,
            'purchase_number': p.purchase_number,
            'purchase_date': p.purchase_date.isoformat(),
            'total_cost': cost,
            'remaining': remaining,
            'pay_status': pay_status,
        })
    return jsonify(result)


@app.route('/api/payments/all-customer-payments', methods=['GET'])
def get_all_customer_payments():
    uid = session.get('user_id')
    query = CustomerPayment.query
    if uid:
        query = query.filter_by(user_id=uid)
    payments = query.order_by(CustomerPayment.payment_date.desc(), CustomerPayment.id.desc()).limit(200).all()
    return jsonify([p.to_dict() for p in payments])


@app.route('/api/payments/all-supplier-payments', methods=['GET'])
def get_all_supplier_payments():
    uid = session.get('user_id')
    query = SupplierPayment.query
    if uid:
        query = query.filter_by(user_id=uid)
    payments = query.order_by(SupplierPayment.payment_date.desc(), SupplierPayment.id.desc()).limit(200).all()
    return jsonify([p.to_dict() for p in payments])


_scan_usage = {}  # {user_id_or_ip: [timestamps]}

@app.route('/api/scan-bill', methods=['POST'])
def scan_bill():
    import base64 as _b64, json as _json, time as _time

    uid = session.get('user_id') or get_client_ip()
    s = get_user_settings()

    # Resolve Gemini key: user's dedicated field → .env fallback
    gemini_key = (s.gemini_api_key or '').strip() if s else ''
    if not gemini_key:
        gemini_key = os.environ.get('GEMINI_API_KEY', '').strip()

    # Resolve Groq key: user's dedicated field → .env fallback
    groq_key = (s.groq_api_key or '').strip() if s else ''
    if not groq_key:
        groq_key = os.environ.get('GROQ_API_KEY', '').strip()

    if not gemini_key and not groq_key:
        return jsonify({'error': 'No scan API key configured. Add a Gemini (AIza...) or Groq (gsk_...) key in Admin → Setup.'}), 503

    # Rate limit on shared keys
    using_shared = (gemini_key == os.environ.get('GEMINI_API_KEY','').strip()) or \
                   (groq_key == os.environ.get('GROQ_API_KEY','').strip())
    if using_shared:
        now = _time.time()
        hits = [t for t in _scan_usage.get(uid, []) if now - t < 3600]
        if len(hits) >= 20:
            return jsonify({'error': 'Hourly scan limit reached (20/hr). Add your own free key in Admin → Setup.'}), 429
        hits.append(now)
        _scan_usage[uid] = hits

    if 'file' not in request.files:
        return jsonify({'error': 'No image uploaded'}), 400
    f = request.files['file']
    if not f.filename:
        return jsonify({'error': 'No file selected'}), 400

    raw = f.read()
    if len(raw) > 10 * 1024 * 1024:
        return jsonify({'error': 'Image too large (max 10 MB)'}), 400

    # Preprocess image: auto-rotate (EXIF), enhance contrast & sharpness
    try:
        from PIL import Image as _PILImage, ImageEnhance as _PILEnhance, ImageOps as _PILOps
        import io as _io
        pil_img = _PILImage.open(_io.BytesIO(raw))
        pil_img = _PILOps.exif_transpose(pil_img)          # fix rotation from phone camera
        pil_img = pil_img.convert('RGB')
        pil_img = _PILEnhance.Contrast(pil_img).enhance(1.6)
        pil_img = _PILEnhance.Sharpness(pil_img).enhance(2.0)
        buf = _io.BytesIO()
        pil_img.save(buf, format='JPEG', quality=92)
        raw = buf.getvalue()
    except Exception:
        pass  # if preprocessing fails, send original

    media_type = 'image/jpeg'
    img_b64 = _b64.standard_b64encode(raw).decode('utf-8')

    system_msg = (
        'You are an expert Pakistani pharmacy and medical supplier bill parser. '
        'Your job is to read supplier estimate/invoice images and extract structured data with 100% accuracy. '
        'Bills are printed thermal receipts with columns: Quantity | Item Description | Packing | S.# | Tax | Retail | Rate | Disc% | Net Amount. '
        'Always return valid JSON only — no explanation, no markdown, no extra text. '
        'Read the bill correctly even if it is rotated, sideways, or partially blurry.'
    )

    prompt = (
        'Extract ALL data from this pharmacy supplier bill image.\n'
        'Return ONLY this exact JSON structure with no extra text:\n'
        '{\n'
        '  "supplier_name": "name printed on bill or null",\n'
        '  "invoice_number": "invoice/estimate number or null",\n'
        '  "date": "date as printed or null",\n'
        '  "items": [\n'
        '    {\n'
        '      "item_name": "medicine name EXACTLY as printed",\n'
        '      "qty": <integer>,\n'
        '      "retail": <retail price number or null>,\n'
        '      "rate": <rate/TP number or null>,\n'
        '      "disc_pct": <discount percentage number or null>,\n'
        '      "amount": <net amount number or null>\n'
        '    }\n'
        '  ],\n'
        '  "total": <total amount or null>,\n'
        '  "previous_balance": <previous balance or null>\n'
        '}\n\n'
        'RULES:\n'
        '- Include EVERY single item row visible — never skip any\n'
        '- qty=1 only if truly unreadable\n'
        '- item_name must be the exact medicine name, clean and complete\n'
        '- Numbers must be actual numbers, not strings\n'
        '- null for any field not visible in the bill'
    )

    raw_text = None

    # Try Gemini first (better vision quality)
    if gemini_key:
        try:
            from google import genai as _genai
            from google.genai import types as _gtypes
            _gc = _genai.Client(api_key=gemini_key)
            full_prompt = system_msg + '\n\n' + prompt
            _gr = _gc.models.generate_content(
                model='gemini-2.0-flash',
                contents=[
                    _gtypes.Part.from_bytes(data=raw, mime_type=media_type),
                    full_prompt
                ]
            )
            raw_text = _gr.text.strip()
            print('[ScanBill] Used Gemini')
        except Exception as e:
            print(f'[ScanBill] Gemini failed: {e}, trying Groq...')
            raw_text = None

    # Fallback to Groq
    if not raw_text and groq_key:
        try:
            from groq import Groq as _Groq
            client = _Groq(api_key=groq_key)
            resp = client.chat.completions.create(
                model='meta-llama/llama-4-scout-17b-16e-instruct',
                messages=[
                    {'role': 'system', 'content': system_msg},
                    {
                        'role': 'user',
                        'content': [
                            {'type': 'image_url', 'image_url': {'url': f'data:{media_type};base64,{img_b64}'}},
                            {'type': 'text', 'text': prompt}
                        ]
                    }
                ],
                max_tokens=2048,
                temperature=0.1
            )
            raw_text = resp.choices[0].message.content.strip()
            print('[ScanBill] Used Groq')
        except Exception as e:
            err_str = str(e)
            if '429' in err_str:
                return jsonify({'error': 'Rate limit hit. Please wait 30 seconds and try again.'}), 429
            return jsonify({'error': f'AI service error: {err_str[:200]}'}), 502

    if not raw_text:
        return jsonify({'error': 'All scan engines failed. Check your API keys.'}), 502

    # Strip markdown code fences if present
    if '```' in raw_text:
        parts = raw_text.split('```')
        for p in parts:
            p = p.strip()
            if p.startswith('json'):
                p = p[4:].strip()
            if p.startswith('{'):
                raw_text = p
                break

    try:
        data = _json.loads(raw_text)
    except Exception:
        return jsonify({'error': 'Could not read bill data from image. Try a clearer photo.'}), 422

    uid = session.get('user_id')

    # Match customer
    matched_customer = None
    cname = (data.get('customer_name') or '').strip()
    if cname:
        # Try customers table first
        cust = Customer.query.filter(
            Customer.name.ilike(f'%{cname}%'),
            db.or_(Customer.user_id == uid, Customer.user_id == None)
        ).first()
        if cust:
            matched_customer = cust.to_dict()

    # Load per-user item customisations for matching
    user_discounts = {}
    user_overrides = {}
    if uid:
        for ud in UserItemDiscount.query.filter_by(user_id=uid).all():
            user_discounts[ud.item_id] = float(ud.discount_pct or 0)
        for ov in UserItemOverride.query.filter_by(user_id=uid).all():
            user_overrides[ov.item_id] = ov

    def _item_dict(item):
        d = item.to_dict()
        if item.is_global and uid:
            d['discount_pct'] = user_discounts.get(item.id, 0)
            ov = user_overrides.get(item.id)
            if ov:
                if ov.tp is not None:           d['tp']           = float(ov.tp)
                if ov.retail_price is not None: d['retail_price'] = float(ov.retail_price)
                if ov.tax_pct is not None:      d['tax_pct']      = float(ov.tax_pct)
                if ov.bonus_text is not None:   d['bonus_text']   = ov.bonus_text
        return d

    matched_items = []
    unmatched = []

    # Also match supplier name (new schema uses supplier_name)
    if not matched_customer:
        sname = (data.get('supplier_name') or '').strip()
        if sname:
            cust = Customer.query.filter(
                Customer.name.ilike(f'%{sname}%'),
                db.or_(Customer.user_id == uid, Customer.user_id == None)
            ).first()
            if cust:
                matched_customer = cust.to_dict()

    for bill_item in data.get('items', []):
        # Support both new schema (item_name) and old (name)
        iname = (bill_item.get('item_name') or bill_item.get('name') or '').strip()
        if not iname:
            continue
        try:
            qty = max(1, int(float(bill_item.get('qty') or bill_item.get('quantity') or 1)))
        except (ValueError, TypeError):
            qty = 1
        bill_retail = bill_item.get('retail') or bill_item.get('rate') or None
        bill_rate   = bill_item.get('rate')   or bill_item.get('retail') or None
        try:
            bill_retail = round(float(bill_retail), 2) if bill_retail else None
            bill_rate   = round(float(bill_rate),   2) if bill_rate   else None
        except (ValueError, TypeError):
            bill_retail = bill_rate = None

        if session.get('is_superadmin') or session.get('is_guest') or not uid:
            base_q = Item.query.filter_by(is_active=True, is_global=True)
        else:
            base_q = Item.query.filter_by(is_active=True).filter(
                db.or_(Item.user_id == uid, Item.is_global == True)
            )

        import re as _re
        def _clean(s):
            return _re.sub(r'[^a-z0-9 ]', '', s.lower().strip())

        clean_name = _clean(iname)

        # 1. Full cleaned name substring match
        item = base_q.filter(Item.name.ilike(f'%{iname}%')).first()

        # 2. Try each consecutive pair of significant words
        if not item:
            words = [w for w in clean_name.split() if len(w) > 2]
            for i in range(len(words) - 1):
                item = base_q.filter(
                    Item.name.ilike(f'%{words[i]}%'),
                    Item.name.ilike(f'%{words[i+1]}%')
                ).first()
                if item:
                    break

        # 3. Best single-word match (longest word first for precision)
        if not item:
            for w in sorted(words, key=len, reverse=True):
                if len(w) > 3:
                    item = base_q.filter(Item.name.ilike(f'%{w}%')).first()
                    if item:
                        break

        if item:
            d = _item_dict(item)
            d['qty'] = qty
            # Override catalog values with bill values where available
            if bill_retail:
                d['retail_price'] = bill_retail
            if bill_rate:
                d['tp'] = bill_rate
            try:
                bill_disc = float(bill_item.get('disc_pct') or 0)
                if bill_disc:
                    d['discount_pct'] = bill_disc
            except (ValueError, TypeError):
                pass
            matched_items.append(d)
        else:
            try:
                bill_disc = float(bill_item.get('disc_pct') or 0)
            except (ValueError, TypeError):
                bill_disc = 0
            unmatched.append({
                'name': iname, 'qty': qty,
                'retail': bill_retail,
                'rate': bill_rate,
                'disc_pct': bill_disc
            })

    return jsonify({
        'customer': matched_customer,
        'items': matched_items,
        'unmatched': unmatched
    })


import click

@app.cli.command('create-superadmin')
def create_superadmin_cmd():
    """Create the superadmin user."""
    existing = User.query.filter_by(username='Admin').first()
    if existing:
        if not existing.is_superadmin:
            existing.is_superadmin = True
            db.session.commit()
            click.echo('Updated existing Admin user → superadmin.')
        else:
            click.echo('Superadmin already exists.')
        return
    password = click.prompt('New superadmin password', hide_input=True, confirmation_prompt=True)
    if len(password) < 12:
        raise click.ClickException('The password must have at least 12 characters.')
    sa = User(username='Admin', password_hash=generate_password_hash(password), is_superadmin=True)
    db.session.add(sa)
    db.session.commit()
    click.echo('Superadmin created: username=Admin')


from whatsapp_agent import install as install_whatsapp_agent
install_whatsapp_agent(app, _frontend, agent_inventory, _parse_demand_pdf_table)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5001)



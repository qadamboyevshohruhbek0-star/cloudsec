"""
SecureCloud — Maxfiy Ma'lumotlar Himoya Tizimi
============================================
Bitiruv Malakaviy Ishi
Mavzu: Bulutli muhitda ma'lumotlarni kriptografik himoya qilish

Texnologiyalar:
  - Backend:    Python 3.11 / Flask 3.0
  - Shifrlash:  AES-256-CBC (PBKDF2-HMAC-SHA256)
  - Auth:       JWT (JSON Web Token) + Bcrypt
  - DB:         SQLite (SQLAlchemy ORM)
  - Frontend:   Vanilla JS + CSS3 (SPA arxitektura)
"""

from flask import Flask, request, jsonify, send_from_directory, Response
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_jwt_extended import (JWTManager, create_access_token, jwt_required, get_jwt_identity)
from flask_cors import CORS
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from datetime import datetime, timedelta
import os, hashlib, re, base64, secrets, string

app = Flask(__name__, static_folder='frontend', static_url_path='')
app.config['SECRET_KEY']                  = os.environ.get('SECRET_KEY', 'securecloud-secret-2025-bmi')
app.config['JWT_SECRET_KEY']              = os.environ.get('JWT_SECRET', 'securecloud-jwt-2025-bmi')
app.config['JWT_ACCESS_TOKEN_EXPIRES']    = timedelta(hours=24)
app.config['SQLALCHEMY_DATABASE_URI']     = 'sqlite:///securecloud.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['MAX_CONTENT_LENGTH']          = 16 * 1024 * 1024

db     = SQLAlchemy(app)
bcrypt = Bcrypt(app)
jwt    = JWTManager(app)
CORS(app)

# ========== MODELS ==========

class User(db.Model):
    __tablename__ = 'user'
    id            = db.Column(db.Integer, primary_key=True)
    email         = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name     = db.Column(db.String(255))
    avatar_color  = db.Column(db.String(7), default='#3b82f6')
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {'id': self.id, 'email': self.email, 'full_name': self.full_name,
                'avatar_color': self.avatar_color, 'created_at': self.created_at.isoformat()}


class Secret(db.Model):
    __tablename__ = 'secret'
    id              = db.Column(db.Integer, primary_key=True)
    user_id         = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    secret_type     = db.Column(db.String(20), nullable=False, default='password')
    title           = db.Column(db.String(255), nullable=False)
    encrypted_value = db.Column(db.LargeBinary, nullable=False)
    iv_value        = db.Column(db.LargeBinary, nullable=False)
    salt_value      = db.Column(db.LargeBinary, nullable=False)
    encrypted_meta  = db.Column(db.LargeBinary)
    iv_meta         = db.Column(db.LargeBinary)
    salt_meta       = db.Column(db.LargeBinary)
    category        = db.Column(db.String(100))
    tags            = db.Column(db.String(255))
    is_favorite     = db.Column(db.Boolean, default=False)
    strength_score  = db.Column(db.Integer, default=0)
    checksum        = db.Column(db.String(64))
    created_at      = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at      = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        return {'id': self.id, 'secret_type': self.secret_type, 'title': self.title,
                'category': self.category, 'tags': self.tags, 'is_favorite': self.is_favorite,
                'strength_score': self.strength_score,
                'created_at': self.created_at.isoformat(),
                'updated_at': (self.updated_at or self.created_at).isoformat()}


class File(db.Model):
    __tablename__ = 'file'
    id                = db.Column(db.Integer, primary_key=True)
    user_id           = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    original_filename = db.Column(db.String(255), nullable=False)
    encrypted_data    = db.Column(db.LargeBinary, nullable=False)
    iv                = db.Column(db.LargeBinary, nullable=False)
    salt              = db.Column(db.LargeBinary, nullable=False)
    file_size         = db.Column(db.Integer)
    file_type         = db.Column(db.String(100))
    description       = db.Column(db.Text)
    checksum          = db.Column(db.String(64))
    created_at        = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {'id': self.id, 'original_filename': self.original_filename,
                'file_size': self.file_size, 'file_type': self.file_type,
                'description': self.description, 'created_at': self.created_at.isoformat()}


class AuditLog(db.Model):
    __tablename__ = 'audit_log'
    id            = db.Column(db.Integer, primary_key=True)
    user_id       = db.Column(db.Integer, nullable=True)
    action        = db.Column(db.String(100), nullable=False)
    resource_type = db.Column(db.String(50))
    ip_address    = db.Column(db.String(45))
    user_agent    = db.Column(db.String(255))
    success       = db.Column(db.Boolean, default=True)
    error_message = db.Column(db.Text)
    timestamp     = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {'id': self.id, 'user_id': self.user_id, 'action': self.action,
                'resource_type': self.resource_type, 'ip_address': self.ip_address,
                'success': self.success, 'error_message': self.error_message,
                'timestamp': self.timestamp.isoformat()}


# ========== CRYPTO MODULE — AES-256-CBC + PBKDF2-HMAC-SHA256 ==========

def derive_key(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=bytes(salt),
                     iterations=100000, backend=default_backend())
    return kdf.derive(password.encode('utf-8'))

def encrypt_data(data, password):
    iv = os.urandom(16); salt = os.urandom(16)
    key = derive_key(password, salt)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc = cipher.encryptor()
    encrypted = enc.update(padded) + enc.finalize()
    return {'encrypted_data': encrypted, 'iv': iv, 'salt': salt}

def decrypt_data(encrypted_data, iv, salt, password):
    key = derive_key(password, bytes(salt))
    cipher = Cipher(algorithms.AES(key), modes.CBC(bytes(iv)), backend=default_backend())
    dec = cipher.decryptor()
    padded = dec.update(bytes(encrypted_data)) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()

def password_strength(pwd):
    score = 0
    if len(pwd) >= 8:  score += 20
    if len(pwd) >= 12: score += 10
    if len(pwd) >= 16: score += 10
    if re.search(r'[a-z]', pwd): score += 15
    if re.search(r'[A-Z]', pwd): score += 15
    if re.search(r'\d',    pwd): score += 15
    if re.search(r'[!@#$%^&*(),.?":{}|<>_\-\+\=\[\]]', pwd): score += 15
    return min(score, 100)

def log_action(user_id, action, ip, resource_type=None, success=True, error=None):
    try:
        ua = request.headers.get('User-Agent', '')[:255]
        entry = AuditLog(user_id=user_id, action=action, ip_address=ip,
                         user_agent=ua, resource_type=resource_type,
                         success=success, error_message=error)
        db.session.add(entry); db.session.commit()
    except Exception as ex:
        print(f"[AUDIT ERROR] {ex}")

def gen_api_key():
    chars = string.ascii_letters + string.digits
    return 'sk-' + ''.join(secrets.choice(chars) for _ in range(48))

def gen_password(length=16, use_symbols=True):
    chars = string.ascii_letters + string.digits
    if use_symbols: chars += '!@#$%^&*()-_=+[]{}|;:,.<>?'
    while True:
        pwd = ''.join(secrets.choice(chars) for _ in range(length))
        if re.search(r'[a-z]', pwd) and re.search(r'[A-Z]', pwd) and re.search(r'\d', pwd):
            return pwd

# ========== AUTH ==========

@app.route('/api/auth/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data: return jsonify({'error': "Ma'lumot yuborilmadi"}), 400
    email = data.get('email','').strip().lower()
    password = data.get('password','')
    full_name = data.get('full_name','').strip()
    if not email or not re.match(r'^[^@]+@[^@]+\.[^@]+$', email):
        return jsonify({'error': "Email noto'g'ri formatda"}), 400
    if len(password) < 6:
        return jsonify({'error': "Parol kamida 6 belgidan iborat bo'lishi kerak"}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({'error': "Bu email allaqachon ro'yxatdan o'tgan"}), 409
    pw_hash = bcrypt.generate_password_hash(password).decode('utf-8')
    colors = ['#3b82f6','#8b5cf6','#10b981','#f59e0b','#ef4444','#06b6d4','#ec4899']
    user = User(email=email, password_hash=pw_hash, full_name=full_name, avatar_color=secrets.choice(colors))
    db.session.add(user); db.session.commit()
    log_action(user.id, 'REGISTER', request.remote_addr, 'user')
    return jsonify({'message': "Muvaffaqiyatli ro'yxatdan o'tdingiz!", 'user': user.to_dict()}), 201

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data: return jsonify({'error': "Ma'lumot yuborilmadi"}), 400
    email = data.get('email','').strip().lower()
    password = data.get('password','')
    user = User.query.filter_by(email=email).first()
    if not user or not bcrypt.check_password_hash(user.password_hash, password):
        log_action(None, 'LOGIN_FAILED', request.remote_addr, 'auth', False)
        return jsonify({'error': "Email yoki parol noto'g'ri"}), 401
    token = create_access_token(identity=str(user.id))
    log_action(user.id, 'LOGIN', request.remote_addr, 'auth')
    return jsonify({'access_token': token, 'user': user.to_dict()}), 200

@app.route('/api/auth/me', methods=['GET'])
@jwt_required()
def me():
    user = User.query.get(int(get_jwt_identity()))
    if not user: return jsonify({'error': 'Foydalanuvchi topilmadi'}), 404
    return jsonify({'user': user.to_dict()}), 200

@app.route('/api/auth/update-profile', methods=['PUT'])
@jwt_required()
def update_profile():
    uid = int(get_jwt_identity())
    user = User.query.get(uid)
    if not user: return jsonify({'error': 'Topilmadi'}), 404
    data = request.get_json() or {}
    if 'full_name' in data and data['full_name'].strip():
        user.full_name = data['full_name'].strip()
    if 'avatar_color' in data:
        user.avatar_color = data['avatar_color']
    db.session.commit()
    log_action(uid, 'PROFILE_UPDATED', request.remote_addr, 'user')
    return jsonify({'message': 'Profil yangilandi!', 'user': user.to_dict()}), 200

# ========== SECRETS ==========

@app.route('/api/secrets', methods=['GET'])
@jwt_required()
def list_secrets():
    uid = int(get_jwt_identity())
    secret_type = request.args.get('type')
    category = request.args.get('category')
    search = request.args.get('search','').lower()
    fav = request.args.get('favorite')
    q = Secret.query.filter_by(user_id=uid)
    if secret_type: q = q.filter_by(secret_type=secret_type)
    if category: q = q.filter_by(category=category)
    if fav == 'true': q = q.filter_by(is_favorite=True)
    items = q.order_by(Secret.updated_at.desc()).all()
    if search:
        items = [s for s in items if search in s.title.lower()
                 or (s.category and search in s.category.lower())
                 or (s.tags and search in s.tags.lower())]
    all_s = Secret.query.filter_by(user_id=uid).all()
    stats = {'total': len(all_s),
             'passwords': sum(1 for s in all_s if s.secret_type=='password'),
             'api_keys':  sum(1 for s in all_s if s.secret_type=='api_key'),
             'databases': sum(1 for s in all_s if s.secret_type=='database'),
             'notes':     sum(1 for s in all_s if s.secret_type=='note'),
             'favorites': sum(1 for s in all_s if s.is_favorite),
             'weak':      sum(1 for s in all_s if s.secret_type=='password' and s.strength_score<40)}
    return jsonify({'secrets': [s.to_dict() for s in items], 'stats': stats}), 200

@app.route('/api/secrets', methods=['POST'])
@jwt_required()
def create_secret():
    uid = int(get_jwt_identity())
    data = request.get_json()
    if not data: return jsonify({'error': "Ma'lumot yuborilmadi"}), 400
    title = data.get('title','').strip()
    secret_type = data.get('secret_type','password')
    value = data.get('value','')
    meta = data.get('meta','')
    category = data.get('category','').strip()
    tags = data.get('tags','').strip()
    password = data.get('master_password','')
    if not title: return jsonify({'error': 'Nom kiritilmadi'}), 400
    if not value: return jsonify({'error': 'Qiymat kiritilmadi'}), 400
    if len(password) < 6: return jsonify({'error': "Master parol kamida 6 belgi bo'lishi kerak"}), 400
    if secret_type not in ['password','api_key','database','note','other']:
        return jsonify({'error': "Noto'g'ri tur"}), 400
    enc = encrypt_data(value.encode('utf-8'), password)
    checksum = hashlib.sha256(value.encode('utf-8')).hexdigest()
    strength = password_strength(value) if secret_type=='password' else 0
    enc_meta = iv_meta = salt_meta = None
    if meta:
        m = encrypt_data(meta.encode('utf-8'), password)
        enc_meta = m['encrypted_data']; iv_meta = m['iv']; salt_meta = m['salt']
    secret = Secret(user_id=uid, secret_type=secret_type, title=title,
                    encrypted_value=enc['encrypted_data'], iv_value=enc['iv'], salt_value=enc['salt'],
                    encrypted_meta=enc_meta, iv_meta=iv_meta, salt_meta=salt_meta,
                    category=category, tags=tags, checksum=checksum, strength_score=strength)
    db.session.add(secret); db.session.commit()
    log_action(uid, 'SECRET_CREATED', request.remote_addr, secret_type)
    return jsonify({'message': 'Muvaffaqiyatli yaratildi!', 'secret': secret.to_dict()}), 201

@app.route('/api/secrets/<int:sid>', methods=['GET'])
@jwt_required()
def get_secret(sid):
    uid = int(get_jwt_identity())
    s = Secret.query.filter_by(id=sid, user_id=uid).first()
    if not s: return jsonify({'error': 'Topilmadi'}), 404
    password = request.args.get('master_password','')
    if not password: return jsonify({'error': 'Master parol talab qilinadi'}), 400
    try:
        value = decrypt_data(s.encrypted_value, s.iv_value, s.salt_value, password)
        value_str = value.decode('utf-8')
        if s.checksum and hashlib.sha256(value).hexdigest() != s.checksum:
            return jsonify({'error': "Ma'lumot yaxlitligi buzilgan!"}), 422
        meta_str = ''
        if s.encrypted_meta:
            try:
                meta_raw = decrypt_data(s.encrypted_meta, s.iv_meta, s.salt_meta, password)
                meta_str = meta_raw.decode('utf-8')
            except: pass
        log_action(uid, 'SECRET_VIEWED', request.remote_addr, s.secret_type)
        return jsonify({'id': s.id, 'title': s.title, 'secret_type': s.secret_type,
                        'value': value_str, 'meta': meta_str, 'category': s.category,
                        'tags': s.tags, 'is_favorite': s.is_favorite,
                        'strength_score': s.strength_score,
                        'created_at': s.created_at.isoformat(),
                        'updated_at': (s.updated_at or s.created_at).isoformat()}), 200
    except Exception as ex:
        log_action(uid, 'SECRET_DECRYPT_FAIL', request.remote_addr, s.secret_type, False, str(ex))
        return jsonify({'error': "Noto'g'ri master parol"}), 422

@app.route('/api/secrets/<int:sid>', methods=['PUT'])
@jwt_required()
def update_secret(sid):
    uid = int(get_jwt_identity())
    s = Secret.query.filter_by(id=sid, user_id=uid).first()
    if not s: return jsonify({'error': 'Topilmadi'}), 404
    data = request.get_json() or {}
    password = data.get('master_password','')
    if len(password) < 6: return jsonify({'error': 'Master parol talab qilinadi'}), 400
    try: decrypt_data(s.encrypted_value, s.iv_value, s.salt_value, password)
    except: return jsonify({'error': "Noto'g'ri master parol"}), 422
    if 'title' in data and data['title'].strip(): s.title = data['title'].strip()
    if 'category' in data: s.category = data['category'].strip()
    if 'tags' in data: s.tags = data['tags'].strip()
    if 'is_favorite' in data: s.is_favorite = bool(data['is_favorite'])
    if 'value' in data and data['value']:
        new_val = data['value']
        enc = encrypt_data(new_val.encode('utf-8'), password)
        s.encrypted_value = enc['encrypted_data']; s.iv_value = enc['iv']; s.salt_value = enc['salt']
        s.checksum = hashlib.sha256(new_val.encode('utf-8')).hexdigest()
        if s.secret_type == 'password': s.strength_score = password_strength(new_val)
    if 'meta' in data:
        if data['meta']:
            m = encrypt_data(data['meta'].encode('utf-8'), password)
            s.encrypted_meta = m['encrypted_data']; s.iv_meta = m['iv']; s.salt_meta = m['salt']
        else: s.encrypted_meta = s.iv_meta = s.salt_meta = None
    s.updated_at = datetime.utcnow()
    db.session.commit()
    log_action(uid, 'SECRET_UPDATED', request.remote_addr, s.secret_type)
    return jsonify({'message': 'Muvaffaqiyatli yangilandi!', 'secret': s.to_dict()}), 200

@app.route('/api/secrets/<int:sid>', methods=['DELETE'])
@jwt_required()
def delete_secret(sid):
    uid = int(get_jwt_identity())
    s = Secret.query.filter_by(id=sid, user_id=uid).first()
    if not s: return jsonify({'error': 'Topilmadi'}), 404
    data = request.get_json() or {}
    password = data.get('master_password','')
    if len(password) < 6: return jsonify({'error': 'Master parol talab qilinadi'}), 400
    try: decrypt_data(s.encrypted_value, s.iv_value, s.salt_value, password)
    except: return jsonify({'error': "Noto'g'ri master parol"}), 422
    stype = s.secret_type
    db.session.delete(s); db.session.commit()
    log_action(uid, 'SECRET_DELETED', request.remote_addr, stype)
    return jsonify({'message': "Muvaffaqiyatli o'chirildi!"}), 200

@app.route('/api/secrets/<int:sid>/favorite', methods=['POST'])
@jwt_required()
def toggle_favorite(sid):
    uid = int(get_jwt_identity())
    s = Secret.query.filter_by(id=sid, user_id=uid).first()
    if not s: return jsonify({'error': 'Topilmadi'}), 404
    s.is_favorite = not s.is_favorite
    db.session.commit()
    return jsonify({'is_favorite': s.is_favorite}), 200

@app.route('/api/secrets/generate-password', methods=['GET'])
@jwt_required()
def generate_password_api():
    length = min(int(request.args.get('length', 16)), 64)
    use_symbols = request.args.get('symbols','true').lower() == 'true'
    pwd = gen_password(length, use_symbols)
    return jsonify({'password': pwd, 'strength': password_strength(pwd)}), 200

@app.route('/api/secrets/generate-apikey', methods=['GET'])
@jwt_required()
def generate_apikey():
    return jsonify({'api_key': gen_api_key()}), 200

@app.route('/api/secrets/check-strength', methods=['POST'])
@jwt_required()
def check_strength():
    data = request.get_json() or {}
    pwd = data.get('password','')
    return jsonify({'score': password_strength(pwd)}), 200

# ========== FILES ==========

ALLOWED_EXTENSIONS = {'txt','pdf','png','jpg','jpeg','doc','docx','xlsx','csv','json','zip','py','md'}

@app.route('/api/files', methods=['GET'])
@jwt_required()
def list_files():
    uid = int(get_jwt_identity())
    files = File.query.filter_by(user_id=uid).order_by(File.created_at.desc()).all()
    total_size = sum(f.file_size or 0 for f in files)
    return jsonify({'files': [f.to_dict() for f in files], 'total_size': total_size}), 200

@app.route('/api/files/upload', methods=['POST'])
@jwt_required()
def upload_file():
    uid = int(get_jwt_identity())
    password = request.form.get('encryption_password','')
    if len(password) < 6: return jsonify({'error': "Shifrlash paroli kamida 6 belgi bo'lishi kerak"}), 400
    text_content = request.form.get('text_content')
    if text_content:
        data = text_content.encode('utf-8')
        filename = request.form.get('filename','matn.txt')
        ftype = 'text/plain'
    elif 'file' in request.files:
        f = request.files['file']
        if not f.filename: return jsonify({'error': 'Fayl tanlanmadi'}), 400
        ext = f.filename.rsplit('.',1)[-1].lower() if '.' in f.filename else ''
        if ext not in ALLOWED_EXTENSIONS: return jsonify({'error': f"Ruxsat etilmagan format: .{ext}"}), 400
        data = f.read()
        if len(data) > 10*1024*1024: return jsonify({'error': "Fayl 10MB dan katta bo'lmasin"}), 413
        filename = f.filename; ftype = f.content_type or 'application/octet-stream'
    else: return jsonify({'error': 'Fayl yoki matn yuborilmadi'}), 400
    checksum = hashlib.sha256(data).hexdigest()
    try: result = encrypt_data(data, password)
    except: return jsonify({'error': 'Shifrlash xatosi'}), 500
    desc = request.form.get('description','')
    new_file = File(user_id=uid, original_filename=filename,
                    encrypted_data=result['encrypted_data'], iv=result['iv'], salt=result['salt'],
                    file_size=len(data), file_type=ftype, description=desc, checksum=checksum)
    db.session.add(new_file); db.session.commit()
    log_action(uid, 'FILE_UPLOADED', request.remote_addr, 'file')
    return jsonify({'message': 'Muvaffaqiyatli shifrlandi va yuklandi!', 'file': new_file.to_dict()}), 201

@app.route('/api/files/<int:file_id>', methods=['GET'])
@jwt_required()
def get_file(file_id):
    uid = int(get_jwt_identity())
    f = File.query.filter_by(id=file_id, user_id=uid).first()
    if not f: return jsonify({'error': 'Fayl topilmadi'}), 404
    password = request.args.get('password','')
    if not password: return jsonify({'error': 'Parol talab qilinadi'}), 400
    try: decrypted = decrypt_data(f.encrypted_data, f.iv, f.salt, password)
    except Exception as ex:
        log_action(uid, 'DECRYPT_FAILED', request.remote_addr, 'file', False, str(ex))
        return jsonify({'error': "Noto'g'ri parol"}), 422
    if f.checksum and hashlib.sha256(decrypted).hexdigest() != f.checksum:
        return jsonify({'error': "Ma'lumot yaxlitligi buzilgan!"}), 422
    log_action(uid, 'FILE_ACCESSED', request.remote_addr, 'file')
    if f.file_type == 'text/plain':
        try: return jsonify({'content': decrypted.decode('utf-8'), 'type': 'text', 'filename': f.original_filename}), 200
        except: pass
    resp = Response(decrypted, status=200, mimetype=f.file_type or 'application/octet-stream')
    safe_name = f.original_filename.encode('ascii','replace').decode()
    resp.headers['Content-Disposition'] = f'attachment; filename="{safe_name}"'
    resp.headers['Content-Length'] = str(len(decrypted))
    resp.headers['Access-Control-Expose-Headers'] = 'Content-Disposition'
    return resp

@app.route('/api/files/<int:file_id>/encrypted', methods=['GET'])
@jwt_required()
def view_encrypted(file_id):
    uid = int(get_jwt_identity())
    f = File.query.filter_by(id=file_id, user_id=uid).first()
    if not f: return jsonify({'error': 'Fayl topilmadi'}), 404
    enc_b64 = base64.b64encode(bytes(f.encrypted_data)).decode('utf-8')
    return jsonify({'encrypted_b64': enc_b64, 'iv': bytes(f.iv).hex(), 'salt': bytes(f.salt).hex(),
                    'encrypted_size': len(f.encrypted_data), 'filename': f.original_filename,
                    'checksum': f.checksum, 'algorithm': 'AES-256-CBC',
                    'kdf': 'PBKDF2-HMAC-SHA256 (100 000 iteratsiya)'}), 200

@app.route('/api/files/<int:file_id>', methods=['DELETE'])
@jwt_required()
def delete_file(file_id):
    uid = int(get_jwt_identity())
    f = File.query.filter_by(id=file_id, user_id=uid).first()
    if not f: return jsonify({'error': 'Fayl topilmadi'}), 404
    db.session.delete(f); db.session.commit()
    log_action(uid, 'FILE_DELETED', request.remote_addr, 'file')
    return jsonify({'message': "Fayl o'chirildi!"}), 200

# ========== DASHBOARD ==========

@app.route('/api/dashboard/stats', methods=['GET'])
@jwt_required()
def dashboard_stats():
    uid = int(get_jwt_identity())
    sec = Secret.query.filter_by(user_id=uid).all()
    fls = File.query.filter_by(user_id=uid).all()
    recent = sorted(sec, key=lambda s: s.updated_at or s.created_at, reverse=True)[:5]
    logs = AuditLog.query.filter_by(user_id=uid).order_by(AuditLog.timestamp.desc()).limit(5).all()
    return jsonify({
        'secrets': {'total': len(sec), 'passwords': sum(1 for s in sec if s.secret_type=='password'),
                    'api_keys': sum(1 for s in sec if s.secret_type=='api_key'),
                    'databases': sum(1 for s in sec if s.secret_type=='database'),
                    'favorites': sum(1 for s in sec if s.is_favorite)},
        'security': {'weak': sum(1 for s in sec if s.secret_type=='password' and s.strength_score<40),
                     'medium': sum(1 for s in sec if s.secret_type=='password' and 40<=s.strength_score<70),
                     'strong': sum(1 for s in sec if s.secret_type=='password' and s.strength_score>=70)},
        'files': {'total': len(fls), 'total_size': sum(f.file_size or 0 for f in fls)},
        'recent_secrets': [s.to_dict() for s in recent],
        'recent_logs': [l.to_dict() for l in logs]
    }), 200

# ========== AUDIT ==========

@app.route('/api/audit/logs', methods=['GET'])
@jwt_required()
def audit_logs():
    uid = int(get_jwt_identity())
    page = int(request.args.get('page',1)); per = 50
    logs = (AuditLog.query.filter_by(user_id=uid)
            .order_by(AuditLog.timestamp.desc())
            .offset((page-1)*per).limit(per).all())
    total = AuditLog.query.filter_by(user_id=uid).count()
    return jsonify({'logs': [l.to_dict() for l in logs], 'total': total, 'pages': (total+per-1)//per}), 200

@app.route('/')
def index():
    return send_from_directory('frontend', 'index.html')

@app.route('/health')
def health():
    return jsonify({'status': 'ok', 'version': '9.0', 'time': datetime.utcnow().isoformat()}), 200

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        print("=" * 55)
        print("   SecureCloud v9.0 — BMI loyihasi")
        print("   AES-256-CBC | JWT | PBKDF2-HMAC-SHA256")
        print("   Brauzerda: http://localhost:5000")
        print("=" * 55)
    app.run(debug=True, host='0.0.0.0', port=5000)

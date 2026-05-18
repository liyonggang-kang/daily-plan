import os
import sqlite3
import hashlib
from datetime import datetime
from functools import wraps
from flask import Flask, request, jsonify, session, send_from_directory

app = Flask(__name__, static_folder='static')
app.secret_key = os.urandom(24).hex()
DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'plans.db')

def get_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    return db

def init_db():
    with get_db() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            phone TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now','localtime'))
        )''')
        db.execute('''CREATE TABLE IF NOT EXISTS plans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            date TEXT NOT NULL,
            slot_id TEXT NOT NULL,
            content TEXT DEFAULT '',
            status TEXT DEFAULT '未开始',
            UNIQUE(username, date, slot_id)
        )''')
        db.execute('''CREATE TABLE IF NOT EXISTS key_plans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            month_key TEXT NOT NULL,
            content TEXT NOT NULL,
            completed INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now','localtime'))
        )''')
        db.execute('''CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            month_key TEXT NOT NULL,
            review TEXT DEFAULT '',
            reflection TEXT DEFAULT '',
            UNIQUE(username, month_key)
        )''')
        # 创建索引
        db.execute('CREATE INDEX IF NOT EXISTS idx_plans_user_date ON plans(username, date)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_keyplans_user_month ON key_plans(username, month_key)')
        # 初始化管理员
        admin = db.execute("SELECT id FROM users WHERE username='admin'").fetchone()
        if not admin:
            pwd = hashlib.sha256('123456'.encode()).hexdigest()
            db.execute("INSERT INTO users (username, phone, password_hash, is_admin) VALUES ('admin','00000000000',?,1)", (pwd,))
            db.commit()

def hash_password(pwd):
    return hashlib.sha256(pwd.encode()).hexdigest()

# 登录检查装饰器
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'username' not in session:
            return jsonify({'error': '请先登录'}), 401
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'username' not in session:
            return jsonify({'error': '请先登录'}), 401
        if not session.get('is_admin'):
            return jsonify({'error': '需要管理员权限'}), 403
        return f(*args, **kwargs)
    return decorated

# ==================== 认证接口 ====================
@app.route('/api/register', methods=['POST'])
def register():
    data = request.json
    username = (data.get('username') or '').strip()
    phone = (data.get('phone') or '').strip()
    password = data.get('password') or ''

    if not username or not phone or not password:
        return jsonify({'error': '请填写所有必填项'}), 400
    if not all(c.isalnum() or '一' <= c <= '鿿' for c in username):
        return jsonify({'error': '用户名只能包含中文、英文、数字'}), 400
    if not phone.isdigit() or len(phone) != 11:
        return jsonify({'error': '请输入正确的11位手机号'}), 400
    if len(password) < 6:
        return jsonify({'error': '密码至少6位'}), 400

    with get_db() as db:
        if db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone():
            return jsonify({'error': '用户名已存在，请更换'}), 400
        if db.execute("SELECT id FROM users WHERE phone=? AND is_admin=0", (phone,)).fetchone():
            return jsonify({'error': '该手机号已被注册'}), 400
        pwd_hash = hash_password(password)
        db.execute("INSERT INTO users (username, phone, password_hash) VALUES (?,?,?)",
                   (username, phone, pwd_hash))
        db.commit()
    return jsonify({'success': True, 'message': '注册成功'})

@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    if not username or not password:
        return jsonify({'error': '请输入用户名和密码'}), 400

    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user or user['password_hash'] != hash_password(password):
            return jsonify({'error': '用户名或密码错误'}), 400

        session['username'] = user['username']
        session['phone'] = user['phone']
        session['is_admin'] = bool(user['is_admin'])

    return jsonify({
        'success': True,
        'user': {
            'username': user['username'],
            'phone': user['phone'],
            'is_admin': bool(user['is_admin'])
        }
    })

@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'success': True})

@app.route('/api/me', methods=['GET'])
def me():
    if 'username' not in session:
        return jsonify({'user': None})
    return jsonify({
        'user': {
            'username': session['username'],
            'phone': session['phone'],
            'is_admin': session.get('is_admin', False)
        }
    })

# ==================== 计划接口 ====================
@app.route('/api/plans', methods=['GET'])
@login_required
def get_plans():
    date = request.args.get('date', '')
    username = session['username']
    with get_db() as db:
        rows = db.execute("SELECT slot_id, content, status FROM plans WHERE username=? AND date=?",
                          (username, date)).fetchall()
        result = {}
        for r in rows:
            result[r['slot_id']] = {'content': r['content'], 'status': r['status']}
        return jsonify({'plans': result})

@app.route('/api/plans', methods=['PUT'])
@login_required
def save_plan():
    data = request.json
    date = data.get('date', '')
    slot_id = data.get('slot_id', '')
    content = (data.get('content') or '').strip()
    status = data.get('status', '未开始')
    username = session['username']

    if not date or not slot_id:
        return jsonify({'error': '参数不完整'}), 400

    with get_db() as db:
        if not content and status == '未开始':
            db.execute("DELETE FROM plans WHERE username=? AND date=? AND slot_id=?",
                       (username, date, slot_id))
        else:
            db.execute('''INSERT INTO plans (username, date, slot_id, content, status)
                          VALUES (?,?,?,?,?)
                          ON CONFLICT(username, date, slot_id) DO UPDATE SET content=?, status=?''',
                       (username, date, slot_id, content, status, content, status))
        db.commit()
    return jsonify({'success': True})

@app.route('/api/plans/month', methods=['GET'])
@login_required
def get_month_plans():
    year = request.args.get('year', '')
    month = request.args.get('month', '')
    username = session['username']
    prefix = f"{year}-{month.zfill(2)}-"
    with get_db() as db:
        rows = db.execute("SELECT date, slot_id, content, status FROM plans WHERE username=? AND date LIKE ?",
                          (username, prefix + '%')).fetchall()
        result = {}
        for r in rows:
            if r['date'] not in result:
                result[r['date']] = {}
            result[r['date']][r['slot_id']] = {'content': r['content'], 'status': r['status']}
        return jsonify({'plans': result})

# ==================== 重点计划接口 ====================
@app.route('/api/keyplans', methods=['GET'])
@login_required
def get_key_plans():
    month_key = request.args.get('month', '')
    username = session['username']
    with get_db() as db:
        rows = db.execute("SELECT id, content, completed, created_at FROM key_plans WHERE username=? AND month_key=? ORDER BY id",
                          (username, month_key)).fetchall()
        return jsonify({'keyplans': [dict(r) for r in rows]})

@app.route('/api/keyplans', methods=['POST'])
@login_required
def add_key_plan():
    data = request.json
    month_key = data.get('month', '')
    content = (data.get('content') or '').strip()
    username = session['username']
    if not content:
        return jsonify({'error': '内容不能为空'}), 400
    with get_db() as db:
        count = db.execute("SELECT COUNT(*) as c FROM key_plans WHERE username=? AND month_key=?",
                           (username, month_key)).fetchone()['c']
        if count >= 10:
            return jsonify({'error': '最多添加10条重点计划'}), 400
        db.execute("INSERT INTO key_plans (username, month_key, content) VALUES (?,?,?)",
                   (username, month_key, content))
        db.commit()
    return jsonify({'success': True})

@app.route('/api/keyplans/<int:plan_id>', methods=['PUT'])
@login_required
def update_key_plan(plan_id):
    data = request.json
    username = session['username']
    with get_db() as db:
        plan = db.execute("SELECT * FROM key_plans WHERE id=? AND username=?", (plan_id, username)).fetchone()
        if not plan:
            return jsonify({'error': '计划不存在'}), 404
        if 'completed' in data:
            db.execute("UPDATE key_plans SET completed=? WHERE id=?", (1 if data['completed'] else 0, plan_id))
        db.commit()
    return jsonify({'success': True})

@app.route('/api/keyplans/<int:plan_id>', methods=['DELETE'])
@login_required
def delete_key_plan(plan_id):
    username = session['username']
    with get_db() as db:
        db.execute("DELETE FROM key_plans WHERE id=? AND username=?", (plan_id, username))
        db.commit()
    return jsonify({'success': True})

# ==================== 复盘反思接口 ====================
@app.route('/api/reviews', methods=['GET'])
@login_required
def get_review():
    month_key = request.args.get('month', '')
    username = session['username']
    with get_db() as db:
        r = db.execute("SELECT review, reflection FROM reviews WHERE username=? AND month_key=?",
                       (username, month_key)).fetchone()
        if r:
            return jsonify({'review': r['review'], 'reflection': r['reflection']})
        return jsonify({'review': '', 'reflection': ''})

@app.route('/api/reviews', methods=['PUT'])
@login_required
def save_review():
    data = request.json
    month_key = data.get('month', '')
    review = data.get('review', '')
    reflection = data.get('reflection', '')
    username = session['username']
    with get_db() as db:
        db.execute('''INSERT INTO reviews (username, month_key, review, reflection)
                      VALUES (?,?,?,?)
                      ON CONFLICT(username, month_key) DO UPDATE SET review=?, reflection=?''',
                   (username, month_key, review, reflection, review, reflection))
        db.commit()
    return jsonify({'success': True})

# ==================== 管理员接口 ====================
@app.route('/api/admin/users', methods=['GET'])
@admin_required
def admin_users():
    with get_db() as db:
        users = db.execute("SELECT username, phone, created_at FROM users WHERE is_admin=0 ORDER BY created_at DESC").fetchall()
        return jsonify({'users': [dict(u) for u in users], 'count': len(users)})

@app.route('/api/admin/users/<username>', methods=['DELETE'])
@admin_required
def admin_delete_user(username):
    with get_db() as db:
        db.execute("DELETE FROM users WHERE username=? AND is_admin=0", (username,))
        db.execute("DELETE FROM plans WHERE username=?", (username,))
        db.execute("DELETE FROM key_plans WHERE username=?", (username,))
        db.execute("DELETE FROM reviews WHERE username=?", (username,))
        db.commit()
    return jsonify({'success': True})

# ==================== 静态文件 ====================
@app.route('/')
def index():
    return send_from_directory('static', 'index.html')

if __name__ == '__main__':
    init_db()
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_DEBUG', 'true').lower() == 'true'
    print("=" * 50)
    print("  每日计划管理系统已启动")
    print("  浏览器打开: http://127.0.0.1:" + str(port))
    print("  管理员: admin / 123456")
    print("=" * 50)
    app.run(debug=debug, host='0.0.0.0', port=port)

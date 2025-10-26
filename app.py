from flask import Flask, render_template, request, redirect, url_for, jsonify, session
from flask_login import LoginManager, login_user, logout_user, login_required, UserMixin, current_user
from urllib.parse import urlparse, urljoin
from utils.db_handler import insert_record, get_all_records, export_csv
from utils.user_handler import create_user, verify_user
from services.virus_total import vt_check
from services.abuse_ipdb import abuse_check
import ipaddress, datetime, os, shutil, atexit

from datetime import timedelta
import uuid

# Generate a unique server instance ID on each startup
SERVER_START_TOKEN = str(uuid.uuid4())

app = Flask(__name__)
app.secret_key = "my_secret"  # use env variable in production

# Use filesystem sessions in a temporary directory that gets cleared on startup
SESSION_DIR = os.path.join(os.path.dirname(__file__), 'flask_session')
if os.path.exists(SESSION_DIR):
    shutil.rmtree(SESSION_DIR)  # Clear all sessions on startup
os.makedirs(SESSION_DIR, exist_ok=True)

app.config['SESSION_TYPE'] = 'filesystem'
app.config['SESSION_FILE_DIR'] = SESSION_DIR
app.config['SESSION_PERMANENT'] = False  # Session expires when browser closes
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=60)  # Session expires after 60 minutes
app.config['SESSION_PROTECTION'] = 'strong'  # Provides strong session protection
app.config['REMEMBER_COOKIE_DURATION'] = timedelta(minutes=60)  # Remember cookie expires after 60 minutes
app.config['REMEMBER_COOKIE_HTTPONLY'] = True  # Cookie not accessible via JavaScript
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = False  # Set to True in production with HTTPS

# Clean up session directory on exit
def cleanup_sessions():
    if os.path.exists(SESSION_DIR):
        shutil.rmtree(SESSION_DIR)

atexit.register(cleanup_sessions)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.session_protection = "strong"

# ---- Flask-Login User Model ----
class User(UserMixin):
    def __init__(self, username):
        self.id = username

@login_manager.user_loader
def load_user(username):
    return User(username)

@app.before_request
def before_request():
    # Check if this session is from a previous server instance
    if 'server_token' in session:
        if session['server_token'] != SERVER_START_TOKEN:
            # Session is from a previous server instance, invalidate it
            session.clear()
            if current_user.is_authenticated:
                logout_user()
            if request.endpoint and request.endpoint != 'login' and request.endpoint != 'register' and not request.endpoint.startswith('static'):
                return redirect(url_for('login'))
    
    session.permanent = True
    app.permanent_session_lifetime = timedelta(minutes=60)
    session.modified = True
    
    # Check if user is authenticated but session is expired
    if current_user.is_authenticated:
        # Get the last activity time from session
        last_active = session.get('last_active')
        if not last_active or datetime.datetime.utcnow() - datetime.datetime.fromisoformat(last_active) > timedelta(minutes=60):
            logout_user()
            session.clear()
            return redirect(url_for('login'))
        
        # Update last activity time
        session['last_active'] = datetime.datetime.utcnow().isoformat()

# -------------------- AUTH ROUTES -------------------- #
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"].strip()
        ok, msg = create_user(username, password)
        if ok:
            return redirect(url_for("login"))
        return render_template("register.html", error=msg)
    return render_template("register.html")

def is_safe_url(target):
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ('http', 'https') and ref_url.netloc == test_url.netloc

@app.route("/login", methods=["GET", "POST"])
def login():
    # If user is already authenticated, redirect to home
    if current_user.is_authenticated:
        return redirect(url_for('home'))

    # Get the next page from query string
    next_page = request.args.get('next')
    
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"].strip()
        if verify_user(username, password):
            # Create user session
            user = User(username)
            # Don't remember the user after browser closes
            login_user(user, remember=False)
            # Make session permanent but with lifetime limit
            session.permanent = True
            session['last_active'] = datetime.datetime.utcnow().isoformat()
            session['server_token'] = SERVER_START_TOKEN  # Mark this session with current server instance
            
            # Validate and use the next page parameter
            if not next_page or not is_safe_url(next_page):
                next_page = url_for('home')
                
            return redirect(next_page)
            
        return render_template("login.html", error="Invalid credentials")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

# -------------------- DASHBOARD -------------------- #
@app.route("/")
@login_required
def home():
    data = get_all_records()
    return render_template("dashboard.html", data=data, user=current_user.id)

@app.route("/lookup", methods=["POST"])
@login_required
def lookup():
    ioc = request.form.get("ioc", "").strip()
    tag = request.form.get("tag", "").strip() or None
    if not ioc:
        return redirect(url_for("home"))

    try:
        ipaddress.ip_address(ioc)
        result = abuse_check(ioc)
    except ValueError:
        result = vt_check(ioc)

    result["queried_at"] = datetime.datetime.utcnow().isoformat()
    if tag:
        result["tag"] = tag
    result["user"] = current_user.id

    insert_record(result)
    return redirect(url_for("home"))

@app.route("/api/data")
@login_required
def api_data():
    return jsonify(get_all_records())

@app.route("/export")
@login_required
def export():
    path = export_csv()
    return jsonify({"success": True, "message": "Document exported successfully"})

if __name__ == "__main__":
    app.run(debug=True)
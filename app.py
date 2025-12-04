# app.py

import os
from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, flash
from flask import jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_mail import Mail, Message
from bcrypt import hashpw, gensalt, checkpw # For secure password handling
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
import random
import time
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from itsdangerous import Serializer as BasicSerializer  # <-- Use the basic Serializer
import os
from werkzeug.utils import secure_filename
from datetime import datetime
import stripe
# --- 1. CONFIGURATION ---
load_dotenv() # Load variables from .env file

app = Flask(__name__)

# Flask Configuration from .env
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')
stripe.api_key = os.getenv('STRIPE_SECRET_KEY')
# SQLAlchemy/Database Configuration
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# Flask-Mail Configuration from .env
app.config['MAIL_SERVER'] = os.getenv('MAIL_SERVER')
app.config['MAIL_PORT'] = os.getenv('MAIL_PORT', 587) # Default port to 587 if not set
app.config['MAIL_USE_TLS'] = os.getenv('MAIL_USE_TLS') == 'True'
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.getenv('MAIL_USERNAME') # Sender defaults to MAIL_USERNAME
UPLOAD_FOLDER = 'static/music_uploads'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
mail = Mail(app)

# --- 2. DATABASE MODEL ---
from datetime import datetime # Ensure this is imported

# app.py (Updated User Model)

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=False, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.LargeBinary, nullable=False)
    location = db.Column(db.String(120), nullable=True)
    balance = db.Column(db.Float, default=0.0)
    transactions = db.relationship('Transaction', backref='author', lazy=True)
    
    # NEW ADMIN & TRACKING FIELDS
    is_admin = db.Column(db.Boolean, default=False)
    last_login = db.Column(db.DateTime)
    ip_address = db.Column(db.String(50))

    def check_password(self, password):
        return checkpw(password.encode('utf-8'), self.password_hash)

    def get_reset_token(self):
        s = BasicSerializer(app.config['SECRET_KEY'])
        return s.dumps({'user_id': self.id, 'timestamp': time.time()})

    @staticmethod
    def verify_reset_token(token, expires_sec=1800):
        s = BasicSerializer(app.config['SECRET_KEY'])
        try:
            data = s.loads(token)
            user_id = data.get('user_id')
            timestamp = data.get('timestamp', 0)
        except:
            return None
        if time.time() - timestamp > expires_sec:
            return None
        return User.query.get(user_id)

class Transaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    amount = db.Column(db.Float, nullable=False)
    type = db.Column(db.String(20), nullable=False) # 'deposit', 'withdraw', 'game_fee', 'game_win'
    status = db.Column(db.String(20), default='pending') # 'pending', 'completed', 'failed'
    details = db.Column(db.String(200))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
def generate_otp():
    # Generates a random 6-digit OTP
    return str(random.randint(100000, 999999))
class Song(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    artist = db.Column(db.String(100), default="Unknown Artist")
    filename = db.Column(db.String(300), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
def generate_verification_token(data):
    # Used for unverified signup data token
    s = BasicSerializer(app.config['SECRET_KEY'])
    return s.dumps(data)

def verify_verification_token(token):
    # Used for reading the unverified signup data token
    s = BasicSerializer(app.config['SECRET_KEY'])
    try:
        return s.loads(token)
    except:
        return None

def hash_password(password):
    # Hash the password with a randomly generated salt
    salt = gensalt()
    return hashpw(password.encode('utf-8'), salt)

def send_email(subject, recipients, body):
    # Sends an email using Flask-Mail. Returns True/False based on success.
    try:
        msg = Message(subject, recipients=recipients, body=body)
        mail.send(msg)
        return True
    except Exception as e:
        print(f"Mail failed to send. Check MAIL_USERNAME/MAIL_PASSWORD in .env. Error: {e}")
        return False
# --- 3. TEMPORARY DATABASE CREATION (Run this ONCE) ---
with app.app_context():
    # This creates the site.db file and the user table if they don't exist
    db.create_all()

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
@login_manager.user_loader
def load_user(user_id):
    # required by Flask-Login, loads a user object from ID
    return User.query.get(int(user_id))
# --- 4. ROUTES (Updated to handle POST for next step) ---

# app.py (Replace the existing @app.route('/login') block)

# app.py (Updated Login Logic)

@app.route('/')
@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        user = User.query.filter_by(email=email).first()

        if user and user.check_password(password):
            login_user(user)
            
            # --- NEW: TRACKING LOGIC ---
            user.last_login = datetime.utcnow()
            user.ip_address = request.remote_addr # Captures IP
            db.session.commit()
            # ---------------------------

            return redirect(url_for('dashboard'))
        else:
            return redirect(url_for('login', error='3')) 

    return render_template('login.html')


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        # 1. Get Form Data
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        location = request.form.get('location')

        # 2. Validation Checks (Remain the same)
        if password != confirm_password:
            print("ERROR: Passwords do not match.")
            return redirect(url_for('signup', error='1'))

        if User.query.filter_by(email=email).first():
            print("ERROR: Email already registered.")
            return redirect(url_for('signup', error='2'))

        # 3. Generate OTP and Tokenize Data
        otp_code = generate_otp()
        # We store all user data + OTP + a timestamp for expiry in the token
        data_to_verify = {
            'username': username,
            'email': email,
            'password_hash': hash_password(password).decode('latin1'), # Decode to store in JSON/token
            'location': location if location else 'Unknown Location',
            'otp': otp_code,
            'otp_timestamp': time.time() # OTP is valid for 5 minutes (300 seconds)
        }

        verification_token = generate_verification_token(data_to_verify)

        # 4. Send OTP Email
        subject = "🔒 Task Treak Account Verification Code"
        body = f"Hello {username},\n\nYour one-time verification code for Task Treak is: \n\n{otp_code}\n\nThis code is valid for 5 minutes. Do not share this code.\n\nBest,\nThe Task Treak System"

        email_success = send_email(subject, [email], body)

        if not email_success:
            print(f"CRITICAL: User data token created, but OTP email failed to send for {email}.")
            return render_template('signup.html', error_message="Verification email failed. Check system logs.")

        # 5. Redirect to OTP verification page
        print(f"SUCCESS: OTP sent to {email}. Redirecting to verification.")
        return redirect(url_for('verify_otp', token=verification_token)) # Pass the token in the URL

    return render_template('signup.html')

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    return render_template('forgot_password.html')


# app.py (New Logout Route)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))
@app.route('/dashboard')
@login_required # <-- Protect this route
def dashboard():

    return render_template('dashboard.html', 
                           username=current_user.username,
                           email=current_user.email)
# app.py (New @app.route('/verify-otp'))

# app.py

@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp():
    # Get the token from the URL (for GET) or the form (for POST)
    token = request.args.get('token') if request.method == 'GET' else request.form.get('token')

    if not token:
        return redirect(url_for('signup')) # No token, send them back to start

    unverified_data = verify_verification_token(token)

    if not unverified_data:
        return render_template('login.html', error_message="Verification link expired or invalid. Please sign up again.")

    if request.method == 'POST':

        submitted_otp = request.form.get('otp_code') 

        # 2. Check Expiry
        expiry_time = unverified_data.get('otp_timestamp', 0) + 300 # 300 seconds (5 minutes)
        if time.time() > expiry_time:
             return render_template('login.html', error_message="OTP expired. Please sign up again.")

        # 3. Check OTP
        if submitted_otp == unverified_data.get('otp'):
            # OTP is correct! Final Commit
            new_user = User(
                username=unverified_data['username'],
                email=unverified_data['email'],
                password_hash=unverified_data['password_hash'].encode('latin1'), # Encode back to bytes
                location=unverified_data['location'],
                
                # --- NEW: Capture IP and Time for Admin Panel ---
                ip_address=request.remote_addr, 
                last_login=datetime.utcnow(),
                balance=0.0
            )

            db.session.add(new_user)
            db.session.commit()

            # Log the user in immediately for convenience
            login_user(new_user) 

            print(f"SUCCESS: User {new_user.email} verified and logged in.")
            return redirect(url_for('dashboard'))

        else:
            return render_template('verify_otp.html', token=token, error_message="Invalid OTP code. Try again.")

    # GET request: render the page.
    return render_template('verify_otp.html', token=token)
# app.py (New Music Route)

# Add this to your imports at the top if missing!

@app.route('/music')
@login_required
def music():
    return render_template('music.html')

# API to get the logged-in user's songs
@app.route('/get-playlist')
@login_required
def get_playlist():
    songs = Song.query.filter_by(user_id=current_user.id).all()
    playlist_data = []
    for song in songs:
        playlist_data.append({
            'title': song.title,
            'artist': song.artist,
            'src': url_for('static', filename='music_uploads/' + song.filename),
            'art': "https://placehold.co/400x400/1a1a1a/FFF?text=Music" # Default art for now
        })
    return jsonify(playlist_data)

# API to handle file upload
@app.route('/upload-song', methods=['POST'])
@login_required
def upload_song():
    if 'file' not in request.files:
        return jsonify({'error': 'No file part'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No selected file'}), 400

    if file:
        filename = secure_filename(file.filename)
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))

        # Save info to Database
        new_song = Song(
            title=filename.replace('.mp3', '').replace('.wav', ''), # Simple title from filename
            artist="User Upload", 
            filename=filename,
            user_id=current_user.id
        )
        db.session.add(new_song)
        db.session.commit()

        return jsonify({'success': 'Song uploaded successfully!'}), 200
# Run the app if the script is executed directly
# app.py (Game Routes)

@app.route('/games')
@login_required
def games_hub():
    return render_template('games.html')

@app.route('/games/roulette')
@login_required
def roulette():
    if current_user.balance < 5:
        history = Transaction.query.filter_by(user_id=current_user.id).order_by(Transaction.timestamp.desc()).all()
        return render_template('wallet.html', 
                               history=history, 
                               error_message="You should top up minimum 5 to play these game or else you can play our tic tac toe for free")
    return render_template('roulette.html')
# app.py (Add under the roulette route)

@app.route('/games/mines')
@login_required
def mines():
    if current_user.balance < 5:
        # Fetch history needed to render wallet page correctly
        history = Transaction.query.filter_by(user_id=current_user.id).order_by(Transaction.timestamp.desc()).all()
        return render_template('wallet.html', 
                               history=history, 
                               error_message="You should top up minimum 5 to play these game or else you can play our tic tac toe for free")
    return render_template('mines.html')
# app.py (Add under the other game routes)

@app.route('/games/tictactoe')
@login_required
def tictactoe():
    return render_template('tictactoe.html')


@app.route('/wallet')
@login_required
def wallet():
    # Fetch user's transaction history
    history = Transaction.query.filter_by(user_id=current_user.id).order_by(Transaction.timestamp.desc()).all()
    return render_template('wallet.html', history=history)
@app.route('/wallet/topup')
@login_required
def topup_page():
    # Pass keys for the payment gateway UI
    return render_template('topup.html', 
                           key=os.getenv('STRIPE_PUBLIC_KEY'), 
                           admin_upi=os.getenv('ADMIN_UPI_ID'))
@app.route('/wallet/withdraw', methods=['GET', 'POST'])
@login_required
def withdraw_page():
    if request.method == 'POST':
        try:
            amount = float(request.form.get('amount'))
            bank_acc = request.form.get('bank_acc')
            phone = request.form.get('phone')
            upi_id = request.form.get('upi_id')

            if amount < 100: # Minimum withdraw example
                return render_template('withdraw.html', error_message="Minimum withdrawal is ₹100.")

            if amount > current_user.balance:
                return render_template('withdraw.html', error_message="Insufficient balance.")
            
            # Deduct balance & Log
            current_user.balance -= amount
            details = f"Bank: {bank_acc} | Ph: {phone} | UPI: {upi_id}"
            txn = Transaction(amount=amount, type='withdraw', status='pending', details=details, user_id=current_user.id)
            
            db.session.add(txn)
            db.session.commit()
            
            # Redirect to Hub with success
            return render_template('wallet.html', 
                                   history=Transaction.query.filter_by(user_id=current_user.id).order_by(Transaction.timestamp.desc()).all(),
                                   success_message="Withdrawal request submitted successfully.")
                                   
        except ValueError:
             return render_template('withdraw.html', error_message="Invalid amount entered.")

    return render_template('withdraw.html')
@app.route('/manual-topup', methods=['POST'])
@login_required
def manual_topup():
    amount = request.form.get('amount')
    txn_id = request.form.get('txn_id')
    
    # Log Pending Transaction
    txn = Transaction(amount=float(amount), type='deposit', status='pending', details=f"UPI Ref: {txn_id}", user_id=current_user.id)
    db.session.add(txn)
    db.session.commit()
    
    # Redirect to Hub
    return render_template('wallet.html', 
                           history=Transaction.query.filter_by(user_id=current_user.id).order_by(Transaction.timestamp.desc()).all(),
                           success_message="Payment submitted! Balance will update after verification.")
# 1. AUTOMATED STRIPE PAYMENT
@app.route('/create-checkout-session', methods=['POST'])
@login_required
def create_checkout_session():
    try:
        data = request.form
        amount = float(data.get('amount'))
        
        if amount < 5:
            return jsonify({'error': 'Minimum top-up is ₹5'}), 400

        checkout_session = stripe.checkout.Session.create(
            payment_method_types=['card'],
            line_items=[{
                'price_data': {
                    'currency': 'inr',
                    'product_data': {
                        'name': 'Task Treak Wallet Top-up',
                    },
                    'unit_amount': int(amount * 100), # Stripe uses paise
                },
                'quantity': 1,
            }],
            mode='payment',
            success_url=url_for('payment_success', amount=amount, _external=True),
            cancel_url=url_for('wallet', _external=True),
        )
        return redirect(checkout_session.url, code=303)
    except Exception as e:
        return str(e)

@app.route('/payment-success')
@login_required
def payment_success():
    amount = request.args.get('amount')
    # Update Balance
    current_user.balance += float(amount)
    
    # Log Transaction
    txn = Transaction(amount=float(amount), type='deposit', status='completed', details='Stripe Auto', user_id=current_user.id)
    db.session.add(txn)
    db.session.commit()
    
    return render_template('wallet.html', success_message=f"Success! Added ₹{amount} to your wallet.")


# 3. WITHDRAW REQUEST
@app.route('/withdraw', methods=['POST'])
@login_required
def withdraw():
    amount = float(request.form.get('amount'))
    bank_acc = request.form.get('bank_acc')
    phone = request.form.get('phone')
    upi_id = request.form.get('upi_id')
    
    if amount > current_user.balance:
        return render_template('wallet.html', error_message="Insufficient balance for withdrawal.")
    
    # Deduct balance immediately to prevent double withdraw, 
    # but mark transaction as 'pending' until admin processes it.
    current_user.balance -= amount
    
    details = f"Bank: {bank_acc} | Ph: {phone} | UPI: {upi_id}"
    txn = Transaction(amount=amount, type='withdraw', status='pending', details=details, user_id=current_user.id)
    
    db.session.add(txn)
    db.session.commit()
    
    return render_template('wallet.html', success_message="Your withdraw request is submitted and its processing kindly wait some time.")
# app.py (Add these new routes)

# --- ADMIN PANEL ROUTES ---

@app.route('/admin')
@login_required
def admin():
    # Security Check: Only allow admins
    if not current_user.is_admin:
        return redirect(url_for('dashboard'))
        
    users = User.query.all()
    # Fetch pending requests
    deposits = Transaction.query.filter_by(type='deposit', status='pending').all()
    withdrawals = Transaction.query.filter_by(type='withdraw', status='pending').all()
    
    return render_template('admin.html', users=users, deposits=deposits, withdrawals=withdrawals)

@app.route('/admin/action/<int:txn_id>/<action>')
@login_required
def admin_action(txn_id, action):
    if not current_user.is_admin:
        return redirect(url_for('dashboard'))
        
    txn = Transaction.query.get_or_404(txn_id)
    
    if action == 'approve':
        txn.status = 'completed'
        if txn.type == 'deposit':
            # Add funds to user
            txn.author.balance += txn.amount
        # If withdraw, funds were already deducted, so just mark complete
        
    elif action == 'reject':
        txn.status = 'rejected'
        if txn.type == 'withdraw':
            # Refund the user since we deducted it on request
            txn.author.balance += txn.amount
            
    db.session.commit()
    return redirect(url_for('admin'))

# --- SECRET ROUTE TO BECOME ADMIN (Run once then delete/ignore) ---
# app.py

# --- SECURE ADMIN CREATION ROUTE ---
# app.py

# --- ADMIN CLAIM ROUTE (PIN PROTECTED) ---
@app.route('/claim-admin', methods=['GET', 'POST'])
@login_required
def claim_admin():
    # If already admin, go to panel
    if current_user.is_admin:
        return redirect(url_for('admin'))

    if request.method == 'POST':
        pin = request.form.get('pin')
        
        # --- SET YOUR 4-DIGIT PASSWORD HERE ---
        SECRET_PIN = "2025" 
        # --------------------------------------

        if pin == SECRET_PIN:
            current_user.is_admin = True
            db.session.commit()
            return redirect(url_for('admin'))
        else:
            return render_template('admin_login.html', error=True)

    return render_template('admin_login.html')
if __name__ == '__main__':
    app.run(debug=True, port=5000)
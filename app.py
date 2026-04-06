from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
import base64
import os
import re
import bcrypt
from datetime import datetime, timedelta

import secrets

app = Flask(__name__)
# FIX 4.5: Secret generation per runtime & strict cookie configuration
app.secret_key = secrets.token_hex(32)
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

DATABASE = 'database.db'

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

# Helper function to track basic interactions in audit_logs
def log_audit(user_id, action, resource, resource_id, ip_address):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO audit_logs (user_id, action, resource, resource_id, ip_address)
        VALUES (?, ?, ?, ?, ?)
    ''', (user_id, action, resource, resource_id, ip_address))
    conn.commit()
    conn.close()

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        # FIX 4.1: Enforcing strict password complexity policies (Length + Letters + Numbers)
        if not email or not password:
            error = "Email si parola sunt necesare."
        elif len(password) < 8:
            error = "Parola trebuie sa aiba minim 8 caractere."
        elif not re.search(r"[a-zA-Z]", password) or not re.search(r"\d", password):
            error = "Parola trebuie sa contina cel putin o litera si o cifra."
        else:
            conn = get_db()
            cursor = conn.cursor()
            
            cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
            if cursor.fetchone():
                error = "Acest utilizator exista deja."
            else:
                # FIX 4.2: Secure storage with bcrypt (Salt automatically generated and appended to hash)
                salt = bcrypt.gensalt()
                hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
                
                cursor.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", (email, hashed_password))
                conn.commit()
                
                user_id = cursor.lastrowid
                log_audit(user_id, 'REGISTER_SECURE', 'auth', str(user_id), request.remote_addr)
                conn.close()
                return redirect(url_for('login'))
            conn.close()
            
    return render_template('register.html', error=error)

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        
        conn = get_db()
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, password_hash, failed_attempts, locked_until FROM users WHERE email = ?", (email,))
        user = cursor.fetchone()

        # FIX 4.4: Generic error message to prevent User Enumeration
        generic_error = "Datele de autentificare sunt incorecte."

        if not user:
            error = generic_error
        else:
            current_attempts = user['failed_attempts']
            
            # FIX 4.3: Prevent Brute Force by checking account lock status
            if user['locked_until']:
                lock_time = datetime.strptime(user['locked_until'], '%Y-%m-%d %H:%M:%S.%f')
                if datetime.now() < lock_time:
                    error = "Cont blocat temporar din cauza incercarilor multiple. Reveniti mai tarziu."
                    conn.close()
                    return render_template('login.html', error=error)
                else:
                    cursor.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE email = ?", (email,))
                    conn.commit()
                    current_attempts = 0
            
            # Secure password check using bcrypt
            if not bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
                error = generic_error
                
                # FIX 4.3: Increment failed attempts and lock out if threshold reached
                new_attempts = current_attempts + 1
                if new_attempts >= 3:
                    lock_until_stamp = datetime.now() + timedelta(minutes=5)
                    cursor.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE email = ?", (new_attempts, lock_until_stamp, email))
                else:
                    cursor.execute("UPDATE users SET failed_attempts = ? WHERE email = ?", (new_attempts, email))
                conn.commit()
            else:
                # Login successful, reset security counters
                cursor.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE email = ?", (email,))
                conn.commit()
                
                session['user_id'] = user['id']
                session['email'] = email
                log_audit(user['id'], 'LOGIN_SECURE', 'auth', str(user['id']), request.remote_addr)
                conn.close()
                return redirect(url_for('dashboard'))

        conn.close()

    return render_template('login.html', error=error)

@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    # Basic Authorization check based on session
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    user_id = session['user_id']
    email = session.get('email', 'Unknown')
    
    conn = get_db()
    cursor = conn.cursor()
    
    # Process setting a new ticket
    if request.method == 'POST':
        title = request.form.get('title')
        description = request.form.get('description')
        
        if title and description:
            cursor.execute('''
                INSERT INTO tickets (title, description, severity, status, owner_id)
                VALUES (?, ?, 'LOW', 'OPEN', ?)
            ''', (title, description, user_id))
            conn.commit()
            log_audit(user_id, 'CREATE_TICKET', 'tickets', str(cursor.lastrowid), request.remote_addr)

    # Fetch User's Tickets
    cursor.execute("SELECT * FROM tickets WHERE owner_id = ?", (user_id,))
    tickets = cursor.fetchall()
    conn.close()
    
    return render_template('dashboard.html', email=email, tickets=tickets)

@app.route('/logout')
def logout():
    user_id = session.get('user_id')
    if user_id:
        log_audit(user_id, 'LOGOUT', 'auth', str(user_id), request.remote_addr)
    # VULNERABILITY: Weak sign-out. Does not invalidate a hijacked token server-side,
    # it merely dumps the dictionary of the client cookie. 
    session.clear()
    return redirect(url_for('login'))

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    error = None
    msg = None
    token = None
    
    if request.method == 'POST':
        email = request.form.get('email')
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
        user = cursor.fetchone()

        if user:
            # FIX 4.6: Cryptographically Secure token with secrets module + Database Expiry limits
            token = secrets.token_urlsafe(32)
            expiry = datetime.now() + timedelta(minutes=15)
            
            cursor.execute("UPDATE users SET reset_token = ?, reset_token_expiry = ? WHERE email = ?", (token, expiry, email))
            conn.commit()
            
            msg = f"Link sigur de reset expira in 15 minute (vezi mai jos pentru simulare):"
        else:
            msg = "Daca adresa este inregistrata, veti primi un email cu pasii de resetare (Simulat aici pt testare)."
            
        conn.close()

    return render_template('forgot.html', error=error, msg=msg, token=token)

@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    token = request.args.get('token') or request.form.get('token')
    
    if not token:
        return redirect(url_for('forgot_password'))
        
    error = None
    conn = get_db()
    cursor = conn.cursor()
    
    # FIX 4.6: Database verification + Expiry Time Validation
    cursor.execute("SELECT email, reset_token_expiry FROM users WHERE reset_token = ?", (token,))
    user = cursor.fetchone()
    
    if not user:
        conn.close()
        return "Token invalid sau neidentificat", 400
        
    expiry_time = datetime.strptime(user['reset_token_expiry'], '%Y-%m-%d %H:%M:%S.%f')
    if datetime.now() > expiry_time:
        conn.close()
        return "Token expirat", 400
        
    email = user['email']

    if request.method == 'POST':
        new_password = request.form.get('password')
        
        # Enforcing password complexity on reset as well
        if len(new_password) < 8 or not re.search(r"[a-zA-Z]", new_password) or not re.search(r"\d", new_password):
            error = "Parola trebuie sa aiba minim 8 caractere, din care o litera si o cifra."
            conn.close()
            return render_template('reset.html', token=token, email=email, error=error)
            
        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), salt).decode('utf-8')
        
        # FIX 4.6: Clearing the token immediately after use prevents Replay attacks
        cursor.execute("UPDATE users SET password_hash = ?, reset_token = NULL, reset_token_expiry = NULL WHERE email = ?", (hashed_password, email))
        conn.commit()
        conn.close()
        
        return redirect(url_for('login'))

    conn.close()
    return render_template('reset.html', token=token, email=email, error=error)

if __name__ == '__main__':
    app.run(debug=True, port=5000)

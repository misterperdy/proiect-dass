from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
import base64
import os

app = Flask(__name__)
# VULNERABILITY: Static and weak secret key makes session cookies predictable/forgeable
app.secret_key = 'super_secret_key_123'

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

        # VULNERABILITY: No password policy whatsoever
        # A single character password like "a" points directly to the Brute Force / Weak Policy issue.
        if not email or not password:
            error = "Email and password are required."
        else:
            conn = get_db()
            cursor = conn.cursor()
            
            # Simple check if exists
            cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
            if cursor.fetchone():
                error = "Acest utilizator exista deja."
            else:
                # VULNERABILITY: Password stored in plaintext (No hashing used)
                cursor.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", (email, password))
                conn.commit()
                
                user_id = cursor.lastrowid
                log_audit(user_id, 'REGISTER', 'auth', str(user_id), request.remote_addr)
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

        # VULNERABILITY: Lack of rate limiting allows infinite brute force attempts
        
        conn = get_db()
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, password_hash FROM users WHERE email = ?", (email,))
        user = cursor.fetchone()

        # VULNERABILITY: User Enumeration based on distinct error messages
        if not user:
            error = "Adresa de email nu a fost gasita in sistem."
        elif user['password_hash'] != password: # VULNERABILITY: Plain text matching
            error = "Parola introdusa este incorecta."
        else:
            # Login successful
            session['user_id'] = user['id']
            session['email'] = email
            log_audit(user['id'], 'LOGIN', 'auth', str(user['id']), request.remote_addr)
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
        conn.close()

        if user:
            # VULNERABILITY: Predictable reset token (Base64 of email address) generated without expiration
            token_string = f"reset_{email}"
            token = base64.b64encode(token_string.encode()).decode()
            msg = f"Link-ul a fost generat vizibil pentru testare:"
        else:
            error = "Utilizatorul nu exista."

    return render_template('forgot.html', error=error, msg=msg, token=token)

@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    token = request.args.get('token') or request.form.get('token')
    
    if not token:
        return redirect(url_for('forgot_password'))
        
    error = None
    
    try:
        # VULNERABILITY: Decrypting the easily guessable token
        decoded = base64.b64decode(token).decode()
        email = decoded.split('_')[1]
    except:
        return "Token invalid", 400

    if request.method == 'POST':
        new_password = request.form.get('password')
        conn = get_db()
        cursor = conn.cursor()
        
        # Updating the password plainly
        cursor.execute("UPDATE users SET password_hash = ? WHERE email = ?", (new_password, email))
        conn.commit()
        conn.close()
        
        return redirect(url_for('login'))

    return render_template('reset.html', token=token, email=email, error=error)

if __name__ == '__main__':
    app.run(debug=True, port=5000)

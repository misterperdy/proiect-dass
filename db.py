import sqlite3
import os
import bcrypt

DATABASE = 'database.db'

def init_db():
    print("Initialising SECURE database...")
    if os.path.exists(DATABASE):
         os.remove(DATABASE) 

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    # Create the 'users' table - SECURED SCHEMA
    # Added fields for handling brute-force protection and secure password resets
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL, 
        role TEXT DEFAULT 'USER',
        failed_attempts INTEGER DEFAULT 0,
        locked_until TIMESTAMP,
        reset_token TEXT,
        reset_token_expiry TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    ''')
    print("Created table: users (Secured schema)")

    # Create the 'tickets' table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT,
        status TEXT DEFAULT 'OPEN',
        owner_id INTEGER,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (owner_id) REFERENCES users(id)
    )
    ''')
    print("Created table: tickets")

    # Create the 'audit_logs' table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT,
        resource TEXT,
        resource_id TEXT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        ip_address TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )
    ''')
    print("Created table: audit_logs")

    # Insert default admin account with a properly salted and hashed password using bcrypt
    salt = bcrypt.gensalt()
    safe_hash = bcrypt.hashpw(b"admin123", salt).decode('utf-8')
    
    cursor.execute('''
    INSERT INTO users (email, password_hash, role) 
    VALUES (?, ?, ?)
    ''', ('admin@authx.local', safe_hash, 'ADMIN'))
    
    conn.commit()
    conn.close()
    print("Database initialisation complete.")

if __name__ == '__main__':
    init_db()

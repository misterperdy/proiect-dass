import sqlite3
import os

DATABASE = 'database.db'

def init_db():
    print("Initialising database...")
    # Remove the old database file (if it exists) to ensure a clean testing environment
    if os.path.exists(DATABASE):
         os.remove(DATABASE) 

    # Establish connection to the new database file
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    # 1. Create the 'users' table
    # Stores the email and password hash. 
    # VULNERABILITY NOTE: In this initial version, passwords will be stored in plain text.
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL, 
        role TEXT DEFAULT 'USER',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        locked BOOLEAN DEFAULT 0
    )
    ''')
    print("Created table: users")

    # 2. Create the 'tickets' table
    # Establishes a one-to-many relationship with the 'users' table using the 'owner_id' foreign key.
    # Essential for demonstrating IDOR or unauthorized access later if access controls are missing.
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

    # 3. Create the 'audit_logs' table
    # Tracks sensitive actions such as logins and ticket creation.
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

    # Insert a default admin user to demonstrate login functionality and user enumeration vulnerabilities
    cursor.execute('''
    INSERT INTO users (email, password_hash, role) 
    VALUES ('admin@authx.local', 'admin123', 'ADMIN')
    ''')
    
    conn.commit()
    conn.close()
    print("Database initialisation complete.")

if __name__ == '__main__':
    init_db()

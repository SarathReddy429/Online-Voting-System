# Online Python compiler (interpreter) to run Python online.
# Write Python 3 code in this on#!/usr/bin/env python3
"""
voting_cli.py
A simple command-line Online Voting System using only Python stdlib and SQLite.
Features:
 - Voter registration & login (voter_id)
 - Admin login (pre-seeded)
 - Add candidates (admin)
 - Cast vote (prevents duplicate voting)
 - View results (admin)
 - Secure password hashing with PBKDF2 (hash + salt)
"""

import sqlite3
import os
import sys
import getpass
import hashlib
import binascii
import time
from typing import Optional, Tuple

DB_PATH = "voting_cli.db"
PBKDF2_ITER = 100_000
SALT_BYTES = 16

# -----------------------
# Utilities: password hashing
# -----------------------
def gen_salt() -> bytes:
    return os.urandom(SALT_BYTES)

def hash_password(password: str, salt: bytes) -> str:
    """
    Returns hex-encoded 'salt$hash' string.
    Uses PBKDF2-HMAC-SHA256.
    """
    pwd = password.encode("utf-8")
    dk = hashlib.pbkdf2_hmac("sha256", pwd, salt, PBKDF2_ITER)
    return f"{binascii.hexlify(salt).decode()}${binascii.hexlify(dk).decode()}"

def verify_password(stored: str, password_attempt: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split("$")
        salt = binascii.unhexlify(salt_hex)
        attempt_hash = hashlib.pbkdf2_hmac("sha256", password_attempt.encode("utf-8"), salt, PBKDF2_ITER)
        return binascii.hexlify(attempt_hash).decode() == dk_hex
    except Exception:
        return False

# -----------------------
# Database initialization
# -----------------------
def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)  # autocommit disabled, but we'll use explicit transactions
    conn.row_factory = sqlite3.Row
    # enforce foreign keys
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def init_db():
    first = not os.path.exists(DB_PATH)
    conn = get_conn()
    c = conn.cursor()
    # Create tables
    c.execute("""
    CREATE TABLE IF NOT EXISTS voters (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        voter_id TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        has_voted INTEGER DEFAULT 0 CHECK(has_voted IN (0,1))
    );
    """)
    c.execute("""
    CREATE TABLE IF NOT EXISTS candidates (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        party TEXT,
        description TEXT
    );
    """)
    c.execute("""
    CREATE TABLE IF NOT EXISTS votes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        voter_id TEXT NOT NULL,
        candidate_id INTEGER NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(candidate_id) REFERENCES candidates(id)
    );
    """)
    c.execute("""
    CREATE TABLE IF NOT EXISTS admins (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL
    );
    """)
    conn.commit()

    # Seed admin and sample candidates if DB just created
    if first:
        admin_user = "admin"
        admin_pass = "adminpass"  # change after first run in real use
        salt = gen_salt()
        ahash = hash_password(admin_pass, salt)
        c.execute("INSERT OR IGNORE INTO admins (username, password_hash) VALUES (?, ?)", (admin_user, ahash))
        c.execute("INSERT INTO candidates (name, party, description) VALUES (?, ?, ?)",
                  ("Alice Kumar", "Party A", "Community leader"))
        c.execute("INSERT INTO candidates (name, party, description) VALUES (?, ?, ?)",
                  ("Ramesh Patel", "Party B", "Education advocate"))
        conn.commit()
        print("Initialized database and seeded admin (admin/adminpass) and two candidates.")
    conn.close()

# -----------------------
# Application flows
# -----------------------
def register_voter():
    print("\n--- Voter Registration ---")
    voter_id = input("Enter voter ID (unique): ").strip()
    name = input("Full name: ").strip()
    if not voter_id or not name:
        print("Voter ID and name are required.")
        return
    while True:
        pw = getpass.getpass("Choose a password: ")
        pw2 = getpass.getpass("Confirm password: ")
        if pw != pw2:
            print("Passwords do not match. Try again.")
        elif len(pw) < 6:
            print("Choose a password of at least 6 characters.")
        else:
            break
    salt = gen_salt()
    phash = hash_password(pw, salt)
    conn = get_conn()
    try:
        conn.execute("INSERT INTO voters (voter_id, name, password_hash) VALUES (?, ?, ?)",
                     (voter_id, name, phash))
        conn.commit()
        print("Registration successful. Please login to vote.")
    except sqlite3.IntegrityError:
        print("Voter ID already registered.")
    finally:
        conn.close()

def voter_login() -> Optional[Tuple[str,str]]:
    print("\n--- Voter Login ---")
    voter_id = input("Voter ID: ").strip()
    pw = getpass.getpass("Password: ")
    conn = get_conn()
    cur = conn.execute("SELECT voter_id, name, password_hash, has_voted FROM voters WHERE voter_id = ?", (voter_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        print("No such voter ID registered.")
        return None
    if verify_password(row["password_hash"], pw):
        print(f"Welcome, {row['name']}!")
        return (row["voter_id"], row["name"])
    else:
        print("Invalid credentials.")
        return None

def cast_vote(voter_id: str):
    conn = get_conn()
    cur = conn.execute("SELECT has_voted FROM voters WHERE voter_id = ?", (voter_id,))
    row = cur.fetchone()
    if not row:
        print("Voter not found (unexpected).")
        conn.close()
        return
    if row["has_voted"]:
        print("You have already voted. Thank you.")
        conn.close()
        return

    candidates = conn.execute("SELECT id, name, party, description FROM candidates").fetchall()
    if not candidates:
        print("No candidates available. Contact admin.")
        conn.close()
        return

    print("\nCandidates:")
    for c in candidates:
        print(f"{c['id']}. {c['name']} ({c['party'] if c['party'] else 'Independent'})")
        if c['description']:
            print(f"   -> {c['description']}")
    try:
        choice = int(input("Enter candidate id to vote for: ").strip())
    except ValueError:
        print("Invalid input.")
        conn.close()
        return
    # ensure candidate exists
    cand = conn.execute("SELECT id FROM candidates WHERE id = ?", (choice,)).fetchone()
    if not cand:
        print("Candidate not found.")
        conn.close()
        return

    # Insert vote and mark has_voted in a transaction
    try:
        cur = conn.cursor()
        cur.execute("BEGIN")
        cur.execute("INSERT INTO votes (voter_id, candidate_id) VALUES (?, ?)", (voter_id, choice))
        cur.execute("UPDATE voters SET has_voted = 1 WHERE voter_id = ?", (voter_id,))
        cur.execute("COMMIT")
        print("Your vote has been recorded. Thank you for voting!")
    except sqlite3.Error as e:
        cur.execute("ROLLBACK")
        print("Error recording vote:", e)
    finally:
        conn.close()

def admin_login() -> Optional[str]:
    print("\n--- Admin Login ---")
    username = input("Admin username: ").strip()
    pw = getpass.getpass("Password: ")
    conn = get_conn()
    row = conn.execute("SELECT username, password_hash FROM admins WHERE username = ?", (username,)).fetchone()
    conn.close()
    if not row:
        print("Admin user not found.")
        return None
    if verify_password(row["password_hash"], pw):
        print(f"Admin '{username}' logged in.")
        return username
    else:
        print("Invalid admin credentials.")
        return None

def admin_menu(admin_user: str):
    while True:
        print("\n--- Admin Menu ---")
        print("1. Add candidate")
        print("2. List candidates")
        print("3. View results")
        print("4. Seed sample voters (for testing)")
        print("5. Logout to main menu")
        choice = input("Choose: ").strip()
        if choice == "1":
            add_candidate()
        elif choice == "2":
            list_candidates()
        elif choice == "3":
            view_results()
        elif choice == "4":
            seed_voters()
        elif choice == "5":
            print("Logging out admin.")
            break
        else:
            print("Invalid choice.")

def add_candidate():
    print("\n--- Add Candidate ---")
    name = input("Candidate name: ").strip()
    party = input("Party (optional): ").strip()
    desc = input("Short description (optional): ").strip()
    if not name:
        print("Name is required.")
        return
    conn = get_conn()
    conn.execute("INSERT INTO candidates (name, party, description) VALUES (?, ?, ?)", (name, party or None, desc or None))
    conn.commit()
    conn.close()
    print("Candidate added.")

def list_candidates():
    conn = get_conn()
    rows = conn.execute("SELECT id, name, party FROM candidates").fetchall()
    conn.close()
    if not rows:
        print("No candidates.")
        return
    print("\nCandidates:")
    for r in rows:
        print(f" - [{r['id']}] {r['name']} ({r['party'] if r['party'] else 'Independent'})")

def view_results():
    conn = get_conn()
    rows = conn.execute("""
        SELECT c.id, c.name, c.party, COUNT(v.id) AS votes
        FROM candidates c
        LEFT JOIN votes v ON c.id = v.candidate_id
        GROUP BY c.id, c.name, c.party
        ORDER BY votes DESC;
    """).fetchall()
    conn.close()
    print("\n--- Results ---")
    if not rows:
        print("No candidates / no votes yet.")
        return
    for r in rows:
        print(f"{r['id']}. {r['name']} ({r['party'] if r['party'] else 'Independent'}) - Votes: {r['votes']}")

def seed_voters():
    print("\nSeeding sample voters (for testing). Password= password123")
    sample = [("VOTER001", "John"), ("VOTER002", "Priya"), ("VOTER003", "Kumar")]
    conn = get_conn()
    for vid, name in sample:
        # try insert; ignore duplicates
        salt = gen_salt()
        phash = hash_password("password123", salt)
        try:
            conn.execute("INSERT INTO voters (voter_id, name, password_hash) VALUES (?, ?, ?)", (vid, name, phash))
        except sqlite3.IntegrityError:
            pass
    conn.commit()
    conn.close()
    print("Seeded sample voters.")

# -----------------------
# Main interactive loop
# -----------------------
def main_menu():
    init_db()
    print("Welcome to CLI Online Voting System")
    while True:
        print("\nMain Menu:")
        print("1. Register as voter")
        print("2. Voter login & vote")
        print("3. Admin login")
        print("4. Seed sample data (dev)")
        print("5. Exit")
        choice = input("Choose: ").strip()
        if choice == "1":
            register_voter()
        elif choice == "2":
            login = voter_login()
            if login:
                voter_id, name = login
                cast_vote(voter_id)
        elif choice == "3":
            admin = admin_login()
            if admin:
                admin_menu(admin)
        elif choice == "4":
            seed_voters()
        elif choice == "5":
            print("Goodbye.")
            break
        else:
            print("Invalid choice.")

if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting.")
        sys.exit(0)
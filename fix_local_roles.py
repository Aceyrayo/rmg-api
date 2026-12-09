"""
This script resets user roles in the local SQLite database.
Run this if you're using the local SQLite database.
"""
import sqlite3
import os

# Find the database file
db_paths = [
    "rmg_database.db",
    "./rmg_database.db",
    os.path.join(os.path.dirname(__file__), "rmg_database.db"),
]

db_path = None
for path in db_paths:
    if os.path.exists(path):
        db_path = path
        break

if not db_path:
    print("ERROR: Could not find rmg_database.db")
    exit(1)

print(f"Using database: {db_path}")

conn = sqlite3.connect(db_path)
cursor = conn.cursor()

# Check current users
cursor.execute('SELECT id, username, email, role, is_verified FROM users')
rows = cursor.fetchall()
print("BEFORE:")
for row in rows:
    print(f'ID: {row[0]}, Username: {row[1]}, Email: {row[2]}, Role: {row[3]}, Verified: {row[4]}')

if not rows:
    print("No users found in local database.")
    print("Your users are likely in Supabase/PostgreSQL (DATABASE_URL).")
    conn.close()
    exit(0)

# Reset all non-admin users to 'client' role
cursor.execute("UPDATE users SET role = 'client' WHERE role != 'admin'")
conn.commit()

# Verify changes
cursor.execute('SELECT id, username, email, role, is_verified FROM users')
rows = cursor.fetchall()
print("\nAFTER:")
for row in rows:
    print(f'ID: {row[0]}, Username: {row[1]}, Email: {row[2]}, Role: {row[3]}, Verified: {row[4]}')

print("\nDone - all non-admin users reset to 'client' role")
conn.close()
"""
Run this script to fix user roles in Supabase/PostgreSQL database.
Set DATABASE_URL environment variable to your Supabase connection string before running.
"""
import os
import sys

# Load DATABASE_URL from environment
DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    print("ERROR: DATABASE_URL environment variable not set")
    print("Set it to your Supabase connection string:")
    print("  $env:DATABASE_URL = \"postgresql://user:pass@host:5432/db\"")
    sys.exit(1)

if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
db = SessionLocal()

try:
    # Check current users
    result = db.execute(text("SELECT id, username, email, role, is_verified FROM users"))
    rows = result.fetchall()
    print("BEFORE:")
    for row in rows:
        print(f'ID: {row[0]}, Username: {row[1]}, Email: {row[2]}, Role: {row[3]}, Verified: {row[4]}')

    # Reset all non-admin users to 'client' role
    db.execute(text("UPDATE users SET role = 'client' WHERE role != 'admin'"))
    db.commit()

    # Verify changes
    result = db.execute(text("SELECT id, username, email, role, is_verified FROM users"))
    rows = result.fetchall()
    print("\nAFTER:")
    for row in rows:
        print(f'ID: {row[0]}, Username: {row[1]}, Email: {row[2]}, Role: {row[3]}, Verified: {row[4]}')

    print("\nDone - all non-admin users reset to 'client' role")
except Exception as e:
    print(f"Error: {e}")
    db.rollback()
finally:
    db.close()
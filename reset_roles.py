import sqlite3
conn = sqlite3.connect('rmg_database.db')
cursor = conn.cursor()

# First check current users
cursor.execute('SELECT id, username, email, role, is_verified FROM users')
rows = cursor.fetchall()
print("BEFORE:")
for row in rows:
    print(f'ID: {row[0]}, Username: {row[1]}, Email: {row[2]}, Role: {row[3]}, Verified: {row[4]}')

# Reset all users to 'client' role except admin
cursor.execute("UPDATE users SET role = 'client' WHERE role != 'admin'")
conn.commit()

# Verify changes
cursor.execute('SELECT id, username, email, role, is_verified FROM users')
rows = cursor.fetchall()
print("\nAFTER:")
for row in rows:
    print(f'ID: {row[0]}, Username: {row[1]}, Email: {row[2]}, Role: {row[3]}, Verified: {row[4]}')

conn.close()
print("\nDone - all non-admin users reset to 'client' role")
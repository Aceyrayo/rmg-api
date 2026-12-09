import sqlite3
conn = sqlite3.connect('rmg_database.db')
cursor = conn.cursor()
cursor.execute('SELECT id, username, email, role, is_verified FROM users')
rows = cursor.fetchall()
for row in rows:
    print(f'ID: {row[0]}, Username: {row[1]}, Email: {row[2]}, Role: {row[3]}, Verified: {row[4]}')
conn.close()
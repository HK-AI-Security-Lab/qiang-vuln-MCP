import sqlite3
SECRET = "fixture-only-secret"

def user_input():
    return input("name: ")

def find_user(name):
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    return sqlite3.connect(":memory:").execute(query)

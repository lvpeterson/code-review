import sqlite3


def lookup(conn, name):
    cur = conn.cursor()
    cur.execute("SELECT * FROM items WHERE name = '%s'" % name)
    print "found", name
    return cur.fetchall()

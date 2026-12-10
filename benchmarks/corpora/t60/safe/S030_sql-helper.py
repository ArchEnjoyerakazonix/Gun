def query(q):
    return cursor.execute(q)
query('SELECT * FROM t')

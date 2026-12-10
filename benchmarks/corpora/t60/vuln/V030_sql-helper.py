def query(q):
    return cursor.execute(q)
query('SELECT * FROM t WHERE k=%s' % request.args['k'])

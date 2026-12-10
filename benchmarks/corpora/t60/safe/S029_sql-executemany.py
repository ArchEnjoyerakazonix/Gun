rows = [('x',), ('y',)]
cursor.executemany('INSERT INTO t VALUES (?)', rows)

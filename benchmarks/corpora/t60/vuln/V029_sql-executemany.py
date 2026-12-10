rows = [(request.json['a'],), (request.json['b'],)]
cursor.executemany('INSERT INTO t VALUES (%s)' % rows[0][0], rows)

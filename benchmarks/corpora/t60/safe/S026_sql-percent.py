uid = request.args['id']
cursor.execute('SELECT * FROM users WHERE id=%s', (uid,))

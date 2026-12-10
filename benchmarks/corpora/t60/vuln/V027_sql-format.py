uid = request.args['id']
cursor.execute('SELECT * FROM users WHERE id={}'.format(uid))

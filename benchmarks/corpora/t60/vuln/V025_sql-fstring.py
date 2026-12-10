uid = request.args['id']
cursor.execute(f'SELECT * FROM users WHERE id={uid}')

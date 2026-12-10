name = request.form['name']
cursor.execute('SELECT * FROM users WHERE name=\'' + name + '\'')

class UserDao:
    def find(self, uid):
        return cursor.execute('SELECT * FROM u WHERE id=?', (uid,))
UserDao().find(request.args['id'])

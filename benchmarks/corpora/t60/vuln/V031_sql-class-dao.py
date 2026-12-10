class UserDao:
    def find(self, uid):
        return cursor.execute(f'SELECT * FROM u WHERE id={uid}')
UserDao().find(request.args['id'])

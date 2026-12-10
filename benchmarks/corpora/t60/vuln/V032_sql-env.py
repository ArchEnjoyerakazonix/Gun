import os
cursor.execute('SELECT * FROM logs WHERE host=\'' + os.environ['HOST'] + '\'')

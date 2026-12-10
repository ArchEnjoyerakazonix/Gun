import os
match request.args['k']:
    case str() as s:
        os.system(s)
    case _:
        os.system('ls')

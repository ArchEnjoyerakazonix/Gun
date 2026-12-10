import os
match 'kw':
    case str() as s:
        os.system(s)
    case _:
        os.system('ls')

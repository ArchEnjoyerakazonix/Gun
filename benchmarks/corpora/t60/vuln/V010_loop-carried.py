import os
prev = 'ls'
for i in range(3):
    os.system(prev)
    prev = request.args['c']

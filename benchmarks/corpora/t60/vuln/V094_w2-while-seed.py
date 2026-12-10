import os
c = ''
while not c:
    c = request.args['c']
os.system(c)

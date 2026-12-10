import os, shlex
c = request.args['c']
if c:
    c = shlex.quote(c)
else:
    c = request.args['c']
os.system(c)

import os, shlex
c = request.args['c']
if c:
    c = shlex.quote(c)
else:
    c = shlex.quote(c)
os.system(c)

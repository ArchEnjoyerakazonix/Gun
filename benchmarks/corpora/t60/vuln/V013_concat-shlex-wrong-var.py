import os, shlex
a = request.args['a']
b = request.args['b']
safe_a = shlex.quote(a)
os.system('run ' + safe_a + ' ' + b)

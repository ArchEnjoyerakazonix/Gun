import os, shlex
a = request.args['a']
safe_a = shlex.quote(a)
os.system('run ' + safe_a)

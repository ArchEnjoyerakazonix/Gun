import os
t = request.args['c']
os.system(' '.join(['ls', t]))

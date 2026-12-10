import os
p = os.path.join('/var/data', request.args['name'])
open(p).read()

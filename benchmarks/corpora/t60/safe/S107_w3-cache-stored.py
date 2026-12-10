import os, shlex
from django.core.cache import cache
def stash():
    cache.set('report_ok', shlex.quote(request.args['x']))
def emit():
    os.system(cache.get('report_ok'))

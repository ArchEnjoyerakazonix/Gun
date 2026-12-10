import os
from django.core.cache import cache
def stash():
    cache.set('report', request.args['x'])
def emit():
    os.system(cache.get('report'))

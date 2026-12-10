import os
from django.utils.safestring import mark_safe
mark_safe(os.environ['BANNER'])

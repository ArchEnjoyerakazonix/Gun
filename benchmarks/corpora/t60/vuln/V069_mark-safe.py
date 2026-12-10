from django.utils.safestring import mark_safe
html_out = mark_safe(request.args['html'])

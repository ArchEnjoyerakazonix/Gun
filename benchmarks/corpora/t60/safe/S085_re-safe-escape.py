import re
pat = re.escape(request.args['frag'])
re.compile(pat)

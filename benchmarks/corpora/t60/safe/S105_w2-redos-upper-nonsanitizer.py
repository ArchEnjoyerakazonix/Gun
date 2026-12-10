import re
re.compile(re.escape(request.args['p'].upper()) + '$')

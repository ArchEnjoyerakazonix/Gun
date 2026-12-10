import re
hits = re.findall(r'[A-Z]{3,}', request.args['text'])

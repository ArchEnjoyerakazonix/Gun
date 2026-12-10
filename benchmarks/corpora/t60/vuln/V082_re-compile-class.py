import re
class Matcher:
    def __init__(self, raw):
        self.pattern = raw
    def hit(self, s):
        return re.match(self.pattern, s)
Matcher(request.args['p']).hit('zzz')

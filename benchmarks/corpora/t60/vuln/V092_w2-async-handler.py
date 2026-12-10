import os
async def go():
    c = request.args['c']
    os.system(c)

import sys
obj = compile(sys.argv[1], 'dyn', 'exec')
exec(obj)

from flask import redirect
def bounce(target):
    return redirect(target)
bounce('/login')

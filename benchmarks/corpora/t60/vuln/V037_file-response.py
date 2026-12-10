from django.http import FileResponse
return FileResponse(open(request.GET['p'], 'rb'))

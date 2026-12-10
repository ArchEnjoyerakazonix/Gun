from aiohttp.web import RedirectResponse
return RedirectResponse(request.match_info['url'])

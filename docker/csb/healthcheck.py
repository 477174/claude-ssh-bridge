import urllib.error
import urllib.request

try:
    urllib.request.urlopen("http://127.0.0.1:8765/mcp", timeout=2)
except urllib.error.HTTPError:
    pass  # 401/405 => server is up

import os
import sys
import urllib.error
import urllib.request

if not os.path.exists("/data/ready"):  # entrypoint: provisioned + vault migrated + first unlock done
    sys.exit(1)
try:
    urllib.request.urlopen("http://127.0.0.1:8765/mcp", timeout=2)
except urllib.error.HTTPError:
    pass  # 401/405 => server is up

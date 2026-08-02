from starlette.templating import Jinja2Templates
from fastapi import Request

templates = Jinja2Templates(directory="web/app/templates")

# Try to load a template manually
print("Loading template...")
try:
    tpl = templates.get_template("dashboard.html")
    print("Template loaded:", tpl)
except Exception as e:
    import traceback
    traceback.print_exc()


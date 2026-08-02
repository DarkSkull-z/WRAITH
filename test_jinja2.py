from jinja2 import Environment, FileSystemLoader

env = Environment(loader=FileSystemLoader("web/app/templates"))
tpl = env.get_template("dashboard.html")
print("Template:", tpl)

# Stand-in for the Frappe 12 request path this app calls.
# Built from frappe v12.28.1 (version-12 line). The same get_signature and
# validate_print_permission bodies are in v12.14.0 (2021-01-27), the v12
# release before this repository's commit, and in v13.0.0.
# Sources are cited on each step. Nothing here is a permission grant the
# erpnext_telegram_integration app does not ship.

import datetime
import hashlib
import importlib
from urllib.parse import unquote

from frappe.utils import cint, get_datetime_str, sanitize_html

whitelisted = []
guest_methods = []
xss_safe_methods = []
allowed_http_methods_for_whitelisted_func = {}

INSTALLED_APPS = ["frappe", "erpnext_telegram_integration"]

# Print Settings defaults from
# frappe/printing/doctype/print_settings/print_settings.json at v12.28.1.
PRINT_SETTINGS = {
	"allow_print_for_draft": 1,
	"allow_print_for_cancelled": 0,
	"with_letterhead": 1,
	"repeat_header_footer": 0,
}

# (user, doctype, ptype) grants. Empty unless a test opts a user in.
# This app's hooks.py does not add DocPerm rows. Frappe permissions.py:39-113
# returns the role permission, and permissions.py:346-347 gives Guest only
# the Guest role. With no DocPerm and no share, has_permission is false.
ROLE_GRANTS = set()
DOCUMENTS = {}
SESSIONS = {}


class _Dict(dict):
	def __getattr__(self, name):
		try:
			return self[name]
		except KeyError:
			raise AttributeError(name)

	def __setattr__(self, name, value):
		self[name] = value

	def get(self, key, default=None):
		return super().get(key, default)


def _dict(value=None, **kwargs):
	if value is None:
		value = {}
	merged = dict(value)
	merged.update(kwargs)
	return _Dict(merged)


class PermissionError(Exception):
	http_status_code = 403


class DoesNotExistError(Exception):
	http_status_code = 404


class AppNotInstalledError(Exception):
	pass


class ValidationError(Exception):
	pass


session = _dict(user="Guest")
flags = _dict(ignore_print_permissions=False)
local = _dict(
	form_dict=_dict(),
	response=_dict(),
	request=None,
	conf=_dict(db_name="test_site", developer_mode=0, rate_limit=None, maintenance_mode=0),
	session=session,
)
response = local.response
conf = local.conf


def _(message, *args, **kwargs):
	return message


def whitelist(allow_guest=False, xss_safe=False, methods=None):
	# frappe/__init__.py:508-538 at v12.28.1
	if not methods:
		methods = ["GET", "POST", "PUT", "DELETE"]

	def innerfn(fn):
		whitelisted.append(fn)
		allowed_http_methods_for_whitelisted_func[fn] = methods
		if allow_guest:
			guest_methods.append(fn)
			if xss_safe:
				xss_safe_methods.append(fn)
		return fn

	return innerfn


def throw(message, exc=ValidationError):
	raise exc(message)


def get_hooks(hook=None):
	# hooks.py leaves override_whitelisted_methods commented out, and defines
	# no has_website_permission hook.
	hooks = {
		"override_whitelisted_methods": {},
		"has_website_permission": {},
	}
	if hook:
		return hooks.get(hook, {})
	return hooks


def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
	# frappe/permissions.py:39-113 at v12.28.1, with this app granting nothing.
	if not user:
		user = session.user
	if user == "Administrator":
		return True
	if (user, doctype, ptype) in ROLE_GRANTS:
		return True
	return False


def has_website_permission(doc=None, ptype="read", user=None, verbose=False, doctype=None):
	# frappe/__init__.py:656-692 at v12.28.1.
	# Documents under test have no has_website_permission, and this app adds
	# no has_website_permission hook, so the result is False.
	if not user:
		user = session.user
	if doc is not None and not isinstance(doc, str):
		if doc.flags.ignore_permissions:
			return True
		doctype = doc.doctype
	hooks = (get_hooks("has_website_permission") or {}).get(doctype, [])
	if hooks:
		return all(hook(doc=doc, ptype=ptype, user=user) for hook in hooks)
	return False


class Document(object):
	def __init__(self, data):
		self.flags = _dict()
		self.doctype = data["doctype"]
		self.name = data["name"]
		self.creation = data["creation"]
		self.docstatus = data.get("docstatus", 0)
		self._data = dict(data)
		fieldnames = [
			key for key in data
			if key not in ("doctype", "name", "creation", "docstatus", "is_submittable")
		]
		self.meta = _dict(
			is_submittable=data.get("is_submittable", 1),
			default_print_format=None,
			title_field=None,
			fields=[_dict(fieldname=name, fieldtype="Data", label=name) for name in fieldnames],
		)

	def get_signature(self):
		# frappe/model/document.py:1192-1194 at v12.28.1
		# (identical at v12.14.0 document.py:1180 and v13.0.0 document.py:1243).
		# SHA-224 of the creation timestamp. No site secret.
		return hashlib.sha224(get_datetime_str(self.creation).encode()).hexdigest()

	def get(self, key, default=None):
		if key == "doctype":
			return self.doctype
		if key == "name":
			return self.name
		return self._data.get(key, default)

	def run_method(self, method, *args, **kwargs):
		return None

	def as_dict(self):
		return dict(self._data)


def get_doc(doctype, name=None, *args, **kwargs):
	# frappe/model/document.py:132-149 at v12.28.1: load_from_db raises
	# DoesNotExistError when the row is missing.
	row = DOCUMENTS.get((doctype, name))
	if not row:
		throw("{0} {1} not found".format(doctype, name), DoesNotExistError)
	return Document(row)


def get_attr(method_string):
	# frappe/__init__.py:1088-1096 at v12.28.1
	app_name = method_string.split(".")[0]
	if app_name not in INSTALLED_APPS:
		throw("App {0} is not installed".format(app_name), AppNotInstalledError)
	modulename, methodname = method_string.rsplit(".", 1)
	module = importlib.import_module(modulename)
	return getattr(module, methodname)


def call(fn, *args, **kwargs):
	# frappe/__init__.py:1098-1127 at v12.28.1. Drops arguments the function
	# does not accept, including cmd.
	if isinstance(fn, str):
		fn = get_attr(fn)
	import inspect
	spec = inspect.getfullargspec(fn)
	allowed = set(spec.args)
	newargs = {}
	for key, value in kwargs.items():
		if key in allowed or spec.varkw:
			newargs[key] = value
	newargs.pop("ignore_permissions", None)
	newargs.pop("flags", None)
	return fn(*args, **newargs)


def validate_print_permission(doc):
	# frappe/www/printview.py:225-233 at v12.28.1
	# (identical at v12.14.0 printview.py:220).
	if local.form_dict.get("key"):
		if local.form_dict.key == doc.get_signature():
			return
	for ptype in ("read", "print"):
		if (not has_permission(doc.doctype, ptype, doc)
				and not has_website_permission(doc)):
			raise PermissionError("No {0} permission".format(ptype))


def _render_standard_print(doc):
	# frappe/templates/print_formats/standard.html calls render_field for every
	# column field. standard_macros.html render_field_with_label emits
	# print_value(df, doc), which is the field value, when the value is not None.
	parts = ["<div class='print-format'>", doc.doctype, " ", doc.name]
	for df in doc.meta.fields:
		value = doc.get(df.fieldname)
		if value is not None:
			parts.append("<div class='value'>{0}</div>".format(value))
	parts.append("</div>")
	return "".join(parts)


def get_rendered_template(doc, name=None, print_format=None, meta=None, no_letterhead=None):
	# frappe/www/printview.py:64-87 at v12.28.1, stopped at the permission and
	# docstatus gates. The template render above is the standard format's
	# field output, which runs only after those gates.
	print_settings = dict(PRINT_SETTINGS)
	if isinstance(no_letterhead, str):
		no_letterhead = cint(no_letterhead)
	doc.flags.in_print = True
	if not flags.ignore_print_permissions:
		validate_print_permission(doc)
	if doc.meta.is_submittable:
		if doc.docstatus == 0 and not cint(print_settings["allow_print_for_draft"]):
			throw("Not allowed to print draft documents", PermissionError)
		if doc.docstatus == 2 and not cint(print_settings["allow_print_for_cancelled"]):
			throw("Not allowed to print cancelled documents", PermissionError)
	doc.run_method("before_print")
	return _render_standard_print(doc)


def printview_get_context(context):
	# frappe/www/printview.py:19-47 at v12.28.1
	if local.form_dict.doc:
		doc = local.form_dict.doc
	else:
		doc = get_doc(local.form_dict.doctype, local.form_dict.name)
	body = get_rendered_template(
		doc,
		no_letterhead=local.form_dict.no_letterhead,
	)
	return {"body": body, "title": doc.name}


def build_page(path):
	# frappe/website/render.py:211-215 and website/context.py:96-98 at v12.28.1.
	# build_page("printview") loads frappe.www.printview and calls its
	# get_context. That module's get_context is printview_get_context above.
	if path != "printview":
		raise DoesNotExistError(path)
	context = printview_get_context({})
	return context["body"]


def get_print(doctype=None, name=None, print_format=None, style=None, html=None,
		as_pdf=False, doc=None, output=None, no_letterhead=0, password=None):
	# frappe/__init__.py:1421-1450 at v12.28.1.
	# Sets print arguments on form_dict and does not clear "key".
	local.form_dict.doctype = doctype
	local.form_dict.name = name
	local.form_dict.format = print_format
	local.form_dict.style = style
	local.form_dict.doc = doc
	local.form_dict.no_letterhead = no_letterhead
	if not html:
		html = build_page("printview")
	return html


def rate_limiter_apply():
	# frappe/rate_limiter.py:14-16 at v12.28.1. No limit unless site conf sets one.
	if conf.rate_limit:
		raise PermissionError("rate limited")


def validate_auth(headers):
	# frappe/api.py:151-153 at v12.28.1. No Authorization header means the
	# request continues without a logged-in user.
	if not headers.get("Authorization"):
		return


def validate_csrf(method, session_data):
	# frappe/auth.py:73-74 at v12.28.1. CSRF is checked for POST, PUT, DELETE.
	if method in ("POST", "PUT", "DELETE"):
		if not session_data.get("csrf_token"):
			return
		raise PermissionError("Invalid Request")


def resolve_session_user(cookies, form):
	# frappe/sessions.py:179-182, 251-264, 283-285, 332-335 at v12.28.1.
	sid = str(form.get("sid") or unquote(cookies.get("sid", "Guest")))
	if sid == "Guest":
		return "Guest"
	user = SESSIONS.get(sid)
	if not user:
		return "Guest"
	return user


def make_form_dict(request):
	# frappe/app.py:165-178 at v12.28.1.
	if request.get("json") is not None:
		args = request["json"]
	else:
		args = request.get("form") or request.get("args") or {}
	local.form_dict = _dict(args)
	if "_" in local.form_dict:
		local.form_dict.pop("_")


def is_whitelisted(method):
	# frappe/handler.py:66-83 at v12.28.1.
	if session.user == "Guest":
		if method not in guest_methods:
			raise PermissionError("Not Allowed, {0}".format(method))
		if method not in xss_safe_methods:
			for key, value in list(local.form_dict.items()):
				if isinstance(value, str):
					local.form_dict[key] = sanitize_html(value)
	else:
		if method not in whitelisted:
			raise PermissionError("Not Allowed, {0}".format(method))


def is_valid_http_method(method, http_method):
	# frappe/handler.py:85-90 at v12.28.1.
	if http_method not in allowed_http_methods_for_whitelisted_func[method]:
		raise PermissionError("Not Allowed, {0}".format(method))


def execute_cmd(cmd):
	# frappe/handler.py:37-64 at v12.28.1.
	for hook in get_hooks("override_whitelisted_methods").get(cmd, []):
		cmd = hook
		break
	method = get_attr(cmd)
	is_whitelisted(method)
	is_valid_http_method(method, local.request.method)
	return call(method, **local.form_dict)


def handle_request(request):
	# frappe/app.py:48-67, frappe/api.py:43-59, frappe/handler.py:17-35,
	# frappe/utils/response.py:41-56 and 93-98 at v12.28.1.
	# Returns (pdf_bytes or None, message, error).
	global response
	local.request = _dict(
		method=request["method"],
		path=request["path"],
		cookies=request.get("cookies") or {},
		headers=request.get("headers") or {},
	)
	local.response = _dict()
	response = local.response
	local.conf = conf
	flags.ignore_print_permissions = False

	if not conf.db_name:
		return None, None, DoesNotExistError("site")
	if conf.maintenance_mode:
		return None, None, PermissionError("Session Stopped")

	make_form_dict(request)
	user = resolve_session_user(local.request.cookies, local.form_dict)
	session.user = user
	local.session = session
	validate_csrf(local.request.method, {})
	rate_limiter_apply()
	validate_auth(local.request.headers)

	parts = local.request.path[1:].split("/", 3)
	call_name = parts[1] if len(parts) > 1 else None
	if call_name != "method":
		return None, None, DoesNotExistError(local.request.path)
	local.form_dict.cmd = parts[2]

	try:
		data = execute_cmd(local.form_dict.cmd)
	except Exception as exc:
		pdf = local.response.get("filecontent")
		return pdf, local.response.get("message"), exc

	if data is not None:
		local.response["message"] = data

	if local.response.get("type") == "pdf":
		return local.response.get("filecontent"), local.response.get("message"), None
	return None, local.response.get("message"), None


def reset_state():
	DOCUMENTS.clear()
	ROLE_GRANTS.clear()
	SESSIONS.clear()
	session.user = "Guest"
	flags.ignore_print_permissions = False

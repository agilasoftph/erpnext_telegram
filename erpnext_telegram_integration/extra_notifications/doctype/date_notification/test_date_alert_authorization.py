# -*- coding: utf-8 -*-
# Authorization tests for the daily date-alert job.
#
# These tests fail while any signed-in user can invoke the whitelisted
# daily job, and while a second run on the same day writes another log
# and another desk notification for a document that was already alerted.
#
# Run from the repository root:
#   python -m unittest erpnext_telegram_integration.extra_notifications.doctype.date_notification.test_date_alert_authorization -v
#
# The dispatch and permission steps below follow Frappe version-12
# (commit 9eeb48ea73bcf623f887919f140b11302ee79986):
#   frappe/app.py application / init_request
#   frappe/auth.py HTTPRequest.validate_csrf_token
#   frappe/api.py handle and validate_auth
#   frappe/handler.py execute_cmd / is_whitelisted / is_valid_http_method
#   frappe/__init__.py whitelist, call, get_all, only_for, get_doc
#   frappe/model/document.py get_doc, insert, has_permission
#   frappe/permissions.py has_permission, get_role_permissions, get_roles
#   frappe/database/database.py get_value, exists
#   frappe/utils/scheduler.py scheduler_task
#   frappe/utils/data.py nowdate, add_to_date
#   frappe/desk/doctype/notification_log/notification_log.py
#   frappe/desk/doctype/notification_settings/notification_settings.py
#   frappe/rate_limiter.py apply
#   frappe/core/doctype/server_script/server_script_utils.py run_server_script_api

from __future__ import unicode_literals

import copy
import datetime
import importlib
import json
import os
import sys
import types
import unittest


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
if REPO_ROOT not in sys.path:
	sys.path.insert(0, REPO_ROOT)

METHOD_PATH = (
	"erpnext_telegram_integration.extra_notifications.doctype."
	"date_notification.date_notification.trigger_daily_alerts"
)
DATE_FORMAT = "%Y-%m-%d"
DATETIME_FORMAT = "%Y-%m-%d %H:%M:%S.%f"

EMPLOYEE = "employee@example.com"
READER = "reader@example.com"
OWNER = "owner@example.com"
EDITOR = "editor@example.com"
ADMINISTRATOR = "Administrator"


class _dict(dict):
	def __getattr__(self, key):
		ret = self.get(key)
		if not ret and key.startswith("__"):
			raise AttributeError(key)
		return ret

	def __setattr__(self, key, value):
		self[key] = value

	def update(self, d):
		super(_dict, self).update(d)
		return self

	def copy(self):
		return _dict(dict(self).copy())


class PermissionError(Exception):
	pass


class ValidationError(Exception):
	pass


class DoesNotExistError(Exception):
	pass


class CSRFTokenError(Exception):
	pass


class Local(object):
	pass


class Request(object):
	def __init__(self, method, path):
		self.method = method
		self.path = path
		self.headers = {}


class MemoryDB(object):
	def __init__(self):
		self.docs = {}
		self.users = set()
		self.seq = 0

	def clear_docs(self):
		self.docs = {}
		self.seq = 0

	def rows(self, doctype):
		return [copy.deepcopy(row) for key, row in self.docs.items() if key[0] == doctype]

	def _filter_rows(self, doctype, filters):
		rows = [row for key, row in self.docs.items() if key[0] == doctype]
		if filters is None:
			return rows
		if isinstance(filters, str):
			return [row for row in rows if row.get("name") == filters]
		return [row for row in rows if row_matches(row, filters)]

	def get_value(self, doctype, filters=None, fieldname="name", ignore=None, as_dict=False,
		debug=False, order_by=None, cache=False):
		if doctype == "User" and isinstance(filters, str):
			if filters not in self.users:
				return None
			if fieldname == "name":
				return filters
			return None
		if doctype == "Notification Settings":
			return None
		rows = self._filter_rows(doctype, filters)
		if not rows:
			return None
		row = rows[0]
		if fieldname == "*":
			return _dict(copy.deepcopy(row)) if as_dict else copy.deepcopy(row)
		if isinstance(fieldname, (list, tuple)):
			if as_dict:
				return _dict({field: row.get(field) for field in fieldname})
			return [row.get(field) for field in fieldname]
		return row.get(fieldname)

	def exists(self, dt, dn=None, cache=False):
		if isinstance(dt, str):
			return self.get_value(dt, dn, "name")
		return None

	def commit(self):
		return None

	def rollback(self):
		return None

	def sql(self, *args, **kwargs):
		return []


def nowdate():
	return datetime.date.today().strftime(DATE_FORMAT)


def now_datetime_string():
	return datetime.datetime.now().strftime(DATETIME_FORMAT)


def add_to_date(date, years=0, months=0, weeks=0, days=0, hours=0, minutes=0,
	seconds=0, as_string=False, as_datetime=False):
	# frappe/utils/data.py add_to_date. Date alerts only pass a date string and days.
	if years or months or weeks or hours or minutes or seconds:
		raise NotImplementedError(date)
	if isinstance(date, str):
		as_string = True
		parsed = datetime.datetime.strptime(date[:10], DATE_FORMAT)
	else:
		parsed = date
	parsed = parsed + datetime.timedelta(days=days)
	if as_string:
		return parsed.strftime(DATE_FORMAT)
	return parsed


def get_link_to_form(doctype, name):
	return "{0}/{1}".format(doctype, name)


def compare(value, op, expected):
	if op in ("=", "=="):
		return value == expected
	if value is None:
		return False
	left = str(value)
	right = str(expected)
	if op == ">=":
		return left >= right
	if op == "<=":
		return left <= right
	if op == ">":
		return left > right
	if op == "<":
		return left < right
	if op == "!=":
		return left != right
	if op == "in":
		return value in expected
	raise AssertionError("unsupported filter operator {0}".format(op))


def row_matches(row, filters):
	clauses = []
	if isinstance(filters, dict):
		clauses.extend(filters.items())
	elif isinstance(filters, (list, tuple)):
		for item in filters:
			if isinstance(item, dict):
				clauses.extend(item.items())
			elif isinstance(item, (list, tuple)):
				clauses.append((item[0], (item[1], item[2])))
	else:
		raise AssertionError("unsupported filters {0!r}".format(filters))
	for field, expected in clauses:
		actual = row.get(field)
		if isinstance(expected, (list, tuple)) and expected and isinstance(expected[0], str):
			if not compare(actual, expected[0], expected[1]):
				return False
		elif actual != expected:
			return False
	return True


def install_frappe_shim():
	frappe = types.ModuleType("frappe")
	frappe.__path__ = []
	local = Local()
	local.flags = _dict(
		in_import=False,
		in_patch=False,
		in_test=False,
		in_install=False,
		in_migrate=False,
		in_setup_wizard=False,
	)
	local.session = _dict(user="Guest", sid="Guest", data=_dict())
	local.form_dict = _dict()
	local.role_permissions = {}
	local.request = None
	local.response = _dict()
	local.conf = _dict()
	local.cache = {}
	frappe.local = local
	frappe.flags = local.flags
	frappe.session = local.session
	frappe.form_dict = local.form_dict
	frappe.conf = local.conf
	frappe.db = MemoryDB()
	frappe._dict = _dict
	frappe.whitelisted = []
	frappe.guest_methods = []
	frappe.xss_safe_methods = []
	frappe.allowed_http_methods_for_whitelisted_func = {}
	frappe.PermissionError = PermissionError
	frappe.ValidationError = ValidationError
	frappe.DoesNotExistError = DoesNotExistError
	frappe.CSRFTokenError = CSRFTokenError
	frappe.CONTROLLERS = {}
	frappe.SHARES = set()
	frappe.ROLE_ASSIGNMENTS = {}
	frappe.META = {}

	def _(msg, lang=None):
		return msg

	frappe._ = _

	def whitelist(allow_guest=False, xss_safe=False, methods=None):
		if not methods:
			methods = ["GET", "POST", "PUT", "DELETE"]

		def innerfn(fn):
			frappe.whitelisted.append(fn)
			frappe.allowed_http_methods_for_whitelisted_func[fn] = methods
			if allow_guest:
				frappe.guest_methods.append(fn)
				if xss_safe:
					frappe.xss_safe_methods.append(fn)
			return fn

		return innerfn

	frappe.whitelist = whitelist

	def set_user(username):
		local.session.user = username
		local.session.sid = username
		local.cache = {}
		local.form_dict = _dict()
		frappe.form_dict = local.form_dict
		local.session.data = _dict()
		local.role_permissions = {}

	frappe.set_user = set_user

	def get_roles(username=None):
		if not local.session:
			return ["Guest"]
		user = username or local.session.user
		if user == "Guest":
			return ["Guest"]
		if user == "Administrator":
			return ["Administrator", "System Manager", "All", "Guest"]
		roles = list(frappe.ROLE_ASSIGNMENTS.get(user, []))
		for standard in ("All", "Guest"):
			if standard not in roles:
				roles.append(standard)
		return roles

	frappe.get_roles = get_roles

	def only_for(roles, message=False):
		if local.flags.in_test:
			return
		if not isinstance(roles, (tuple, list)):
			roles = (roles,)
		if not set(roles).intersection(get_roles()):
			raise PermissionError

	frappe.only_for = only_for

	def throw(msg, exc=None, title=None, is_minimizable=False, wide=False, as_list=False):
		exc = ValidationError if exc is None else exc
		raise exc(msg)

	frappe.throw = throw

	def msgprint(msg, raise_exception=False, **kwargs):
		if raise_exception:
			raise ValidationError(msg)

	frappe.msgprint = msgprint

	def log_error(message=None, title=None):
		return _dict(name="error-log")

	frappe.log_error = log_error

	def get_traceback():
		return "traceback"

	frappe.get_traceback = get_traceback

	def safe_eval(code, eval_globals, eval_locals):
		return eval(code, {"__builtins__": {}}, eval_locals)  # noqa: S307

	frappe.safe_eval = safe_eval

	def get_request_header(key, default=None):
		if local.request is None:
			return default
		return local.request.headers.get(key, default)

	frappe.get_request_header = get_request_header

	def get_hooks(hook=None, default=None):
		if hook == "override_whitelisted_methods":
			return {}
		return default if default is not None else {}

	frappe.get_hooks = get_hooks

	def is_table(doctype):
		meta = frappe.META.get(doctype)
		return bool(meta and getattr(meta, "istable", 0))

	frappe.is_table = is_table

	def get_meta(doctype, cached=True):
		meta = frappe.META.get(doctype)
		if meta is None:
			meta = Meta(doctype, [])
		return meta

	frappe.get_meta = get_meta

	def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
		if not user:
			user = local.session.user
		if not doctype and doc is not None:
			doctype = doc.doctype
		if is_table(doctype):
			return True
		if user == "Administrator":
			return True
		meta = get_meta(doctype)
		allowed = role_has_permission(meta, user, ptype)
		if not allowed and doc is not None and ptype in ("read", "write", "share", "email", "print"):
			doc_name = doc.get("name") if not isinstance(doc, str) else doc
			allowed = (doctype, doc_name, user, ptype) in frappe.SHARES or (
				ptype in ("email", "print") and (doctype, doc_name, user, "read") in frappe.SHARES
			)
		if throw and not allowed:
			raise PermissionError(doctype)
		return bool(allowed)

	frappe.has_permission = has_permission

	def role_has_permission(meta, user, ptype):
		roles = set(get_roles(user))
		for perm in meta.permissions:
			if perm.get("role") in roles and int(perm.get("permlevel") or 0) == 0 and perm.get(ptype):
				if not perm.get("if_owner"):
					return True
		return False

	def get_attr(method_path):
		module_name, method_name = method_path.rsplit(".", 1)
		module = importlib.import_module(module_name)
		return getattr(module, method_name)

	frappe.get_attr = get_attr

	def get_newargs(fn, kwargs):
		import inspect
		try:
			spec = inspect.getfullargspec(fn)
			fnargs = spec.args
			varkw = spec.varkw
		except TypeError:
			fnargs = []
			varkw = None
		newargs = {}
		for key, value in kwargs.items():
			if key in fnargs or varkw:
				newargs[key] = value
		newargs.pop("ignore_permissions", None)
		newargs.pop("flags", None)
		return newargs

	def call(fn, *args, **kwargs):
		if isinstance(fn, str):
			fn = get_attr(fn)
		return fn(*args, **get_newargs(fn, kwargs))

	frappe.call = call

	def project(row, fields):
		if not fields or fields == "*" or fields == ["*"]:
			return _dict(copy.deepcopy(row))
		if isinstance(fields, str):
			fields = [fields]
		return _dict({field: row.get(field) for field in fields})

	def visible_rows(doctype, ignore_permissions):
		rows = [row for key, row in frappe.db.docs.items() if key[0] == doctype]
		if ignore_permissions or local.session.user == "Administrator":
			return rows
		meta = get_meta(doctype)
		if role_has_permission(meta, local.session.user, "read"):
			return rows
		shared = set()
		for share_doctype, name, user, ptype in frappe.SHARES:
			if share_doctype == doctype and user == local.session.user and ptype == "read":
				shared.add(name)
		return [row for row in rows if row.get("name") in shared]

	def get_list(doctype, *args, **kwargs):
		if args:
			kwargs.setdefault("fields", args[0])
		ignore_permissions = kwargs.get("ignore_permissions", False)
		rows = visible_rows(doctype, ignore_permissions)
		filters = kwargs.get("filters")
		if filters:
			rows = [row for row in rows if row_matches(row, filters)]
		limit = kwargs.get("limit_page_length", 20)
		if limit:
			rows = rows[:limit]
		return [project(row, kwargs.get("fields")) for row in rows]

	def get_all(doctype, *args, **kwargs):
		kwargs["ignore_permissions"] = True
		if "limit_page_length" not in kwargs:
			kwargs["limit_page_length"] = 0
		return get_list(doctype, *args, **kwargs)

	frappe.get_list = get_list
	frappe.get_all = get_all
	frappe.db.get_all = get_all

	utils = types.ModuleType("frappe.utils")
	utils.nowdate = nowdate
	utils.add_to_date = add_to_date
	utils.get_link_to_form = get_link_to_form
	frappe.utils = utils

	model = types.ModuleType("frappe.model")
	model.__path__ = []
	document = types.ModuleType("frappe.model.document")

	class Document(object):
		def __init__(self, *args, **kwargs):
			self.flags = _dict()
			self.doctype = None
			self.name = None
			data = None
			if args and isinstance(args[0], str):
				self.doctype = args[0]
				if len(args) == 1:
					self.name = args[0]
					return
				self.name = args[1]
				self.load_from_db()
				return
			if args and isinstance(args[0], dict):
				data = args[0]
			elif kwargs:
				data = kwargs
			if data:
				self.update(data)
			else:
				raise ValueError("Illegal arguments")

		def update(self, data):
			for key, value in data.items():
				if isinstance(value, list):
					value = [_dict(item) if isinstance(item, dict) else item for item in value]
				setattr(self, key, value)
			return self

		def get(self, key, default=None):
			return getattr(self, key, default)

		def set(self, key, value):
			setattr(self, key, value)

		def load_from_db(self):
			data = frappe.db.get_value(self.doctype, self.name, "*", as_dict=1)
			if not data:
				frappe.throw("{0} {1} not found".format(self.doctype, self.name), DoesNotExistError)
			self.update(data)

		def has_permission(self, permtype="read", verbose=False):
			if self.flags.ignore_permissions:
				return True
			return frappe.has_permission(self.doctype, permtype, self, verbose=verbose)

		def check_permission(self, permtype="read", permlevel=None):
			if not self.has_permission(permtype):
				frappe.throw("Insufficient Permission for {0}".format(self.doctype), PermissionError)

		def run_method(self, method, **kwargs):
			fn = getattr(self, method, None)
			if fn:
				return fn(**kwargs)

		def insert(self, ignore_permissions=None, ignore_links=None, ignore_if_duplicate=False,
			ignore_mandatory=None):
			if self.flags.get("in_print"):
				return self
			if ignore_permissions is not None:
				self.flags.ignore_permissions = ignore_permissions
			self.check_permission("create")
			if not getattr(self, "creation", None):
				self.creation = now_datetime_string()
				self.modified = self.creation
			if not getattr(self, "owner", None):
				self.owner = frappe.session.user
			self.modified_by = frappe.session.user
			if not getattr(self, "name", None):
				frappe.db.seq += 1
				self.name = "ROW-{0:05d}".format(frappe.db.seq)
			stored = {}
			for key, value in self.__dict__.items():
				if key in ("flags",) or key.startswith("_"):
					continue
				if isinstance(value, _dict):
					value = dict(value)
				stored[key] = value
			stored["doctype"] = self.doctype
			stored["name"] = self.name
			frappe.db.docs[(self.doctype, self.name)] = stored
			self.run_method("after_insert")
			return self

	def get_doc(*args, **kwargs):
		if args and isinstance(args[0], str):
			doctype = args[0]
			name = args[1] if len(args) > 1 else None
			cls = frappe.CONTROLLERS.get(doctype, Document)
			if name is None:
				return cls({"doctype": doctype})
			return cls(doctype, name)
		data = args[0] if args else kwargs
		cls = frappe.CONTROLLERS.get(data.get("doctype"), Document)
		return cls(data)

	document.Document = Document
	document.get_doc = get_doc
	frappe.get_doc = get_doc

	def new_doc(doctype, parent_doc=None, parentfield=None, as_dict=False):
		cls = frappe.CONTROLLERS.get(doctype, Document)
		return cls({"doctype": doctype})

	frappe.new_doc = new_doc

	desk = types.ModuleType("frappe.desk")
	desk.__path__ = []
	desk_doctype = types.ModuleType("frappe.desk.doctype")
	desk_doctype.__path__ = []
	notification_pkg = types.ModuleType("frappe.desk.doctype.notification_log")
	notification_pkg.__path__ = []
	notification_log = types.ModuleType("frappe.desk.doctype.notification_log.notification_log")

	def is_notifications_enabled(user):
		enabled = frappe.db.get_value("Notification Settings", user, "enabled")
		if enabled is None:
			return True
		return enabled

	def make_notification_logs(doc, users):
		for user in users:
			if frappe.db.exists("User", user):
				if is_notifications_enabled(user):
					if doc.type == "Energy Point":
						return
					log = frappe.new_doc("Notification Log")
					log.update(doc)
					log.for_user = user
					if isinstance(log.subject, str):
						log.subject = log.subject.replace("<div>", "").replace("</div>", "")
					if log.for_user != log.from_user or doc.type == "Energy Point":
						log.insert(ignore_permissions=True)

	def enqueue(method, **kwargs):
		kwargs.pop("now", None)
		fn = get_attr(method) if isinstance(method, str) else method
		accepted = get_newargs(fn, kwargs)
		return fn(**accepted)

	frappe.enqueue = enqueue

	def enqueue_create_notification(users, doc):
		if frappe.flags.in_install:
			return
		doc = _dict(doc)
		if isinstance(users, str):
			users = [user.strip() for user in users.split(",") if user.strip()]
		frappe.enqueue(
			"frappe.desk.doctype.notification_log.notification_log.make_notification_logs",
			doc=doc,
			users=users,
			now=frappe.flags.in_test,
		)

	notification_log.enqueue_create_notification = enqueue_create_notification
	notification_log.make_notification_logs = make_notification_logs
	notification_log.is_notifications_enabled = is_notifications_enabled

	def is_whitelisted(method):
		if frappe.session["user"] == "Guest":
			if method not in frappe.guest_methods:
				frappe.msgprint("Not permitted")
				raise frappe.PermissionError("Not Allowed, {0}".format(method))
		else:
			if method not in frappe.whitelisted:
				frappe.msgprint("Not permitted")
				raise frappe.PermissionError("Not Allowed, {0}".format(method))

	def is_valid_http_method(method):
		http_method = frappe.local.request.method
		if http_method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
			frappe.msgprint("Not permitted")
			raise frappe.PermissionError("Not Allowed, {0}".format(method))

	def validate_auth():
		if frappe.get_request_header("Authorization") is None:
			return
		raise AssertionError("this dispatch does not use an authorization header")

	def validate_csrf_token():
		request = frappe.local.request
		if request and request.method in ("POST", "PUT", "DELETE"):
			if not frappe.local.session:
				return
			token = frappe.local.session.data.get("csrf_token")
			if not token or frappe.local.session.data.get("device") == "mobile" or frappe.conf.get("ignore_csrf"):
				return
			csrf_token = frappe.get_request_header("X-Frappe-CSRF-Token")
			if not csrf_token and "csrf_token" in frappe.local.form_dict:
				csrf_token = frappe.local.form_dict.csrf_token
			if token != csrf_token:
				frappe.throw("Invalid Request", CSRFTokenError)

	def run_server_script_api(method):
		return None

	def execute_cmd(cmd):
		for hook in frappe.get_hooks("override_whitelisted_methods", {}).get(cmd, []):
			cmd = hook
			break
		if run_server_script_api(cmd):
			return None
		method = get_attr(cmd)
		is_whitelisted(method)
		is_valid_http_method(method)
		return frappe.call(method, **frappe.form_dict)

	def handle_request():
		if frappe.conf.get("rate_limit"):
			raise AssertionError("rate_limit is not part of the default site config")
		validate_auth()
		if frappe.form_dict.cmd:
			return execute_cmd(frappe.form_dict.cmd)
		return None

	def dispatch_whitelisted_method(user, http_method="GET"):
		# Mirrors a logged-in request to /api/method/<dotted path>.
		# init_request connects with set_admin_as_user=False, HTTPRequest resumes
		# the caller's session, then api.handle routes "method" back into handler.handle.
		set_user(user)
		local.request = Request(http_method, "/api/method/" + METHOD_PATH)
		local.form_dict = _dict(cmd=METHOD_PATH)
		frappe.form_dict = local.form_dict
		validate_csrf_token()
		parts = local.request.path[1:].split("/", 3)
		if parts[1] == "method":
			local.form_dict.cmd = parts[2]
			frappe.form_dict = local.form_dict
		return handle_request()

	frappe.dispatch_whitelisted_method = dispatch_whitelisted_method

	def run_scheduler_job():
		# scheduler_task connects as Administrator and calls the hook directly.
		set_user(ADMINISTRATOR)
		local.flags.in_scheduler = True
		return get_attr(METHOD_PATH)()

	frappe.run_scheduler_job = run_scheduler_job

	sys.modules["frappe"] = frappe
	sys.modules["frappe.utils"] = utils
	sys.modules["frappe.model"] = model
	sys.modules["frappe.model.document"] = document
	sys.modules["frappe.desk"] = desk
	sys.modules["frappe.desk.doctype"] = desk_doctype
	sys.modules["frappe.desk.doctype.notification_log"] = notification_pkg
	sys.modules["frappe.desk.doctype.notification_log.notification_log"] = notification_log
	return frappe


class Meta(object):
	def __init__(self, name, permissions, istable=0):
		self.name = name
		self.permissions = permissions
		self.istable = istable
		self.is_submittable = 0
		self.allow_import = 0

	def get_table_fields(self):
		return []


def load_permissions(filename):
	path = os.path.join(
		REPO_ROOT,
		"erpnext_telegram_integration",
		"extra_notifications",
		"doctype",
		filename,
		filename + ".json",
	)
	with open(path, "r") as handle:
		return json.load(handle)["permissions"]


FRAPPE = install_frappe_shim()
FRAPPE.META["Date Notification"] = Meta("Date Notification", load_permissions("date_notification"))
FRAPPE.META["Extra Notification Log"] = Meta(
	"Extra Notification Log", load_permissions("extra_notification_log")
)
FRAPPE.META["Contract Date"] = Meta("Contract Date", [], istable=1)

import erpnext_telegram_integration.extra_notifications.doctype.date_notification.date_notification as date_notification  # noqa: E402
import erpnext_telegram_integration.extra_notifications.doctype.extra_notification_log.extra_notification_log as extra_notification_log  # noqa: E402

FRAPPE.CONTROLLERS["Date Notification"] = date_notification.DateNotification
FRAPPE.CONTROLLERS["Extra Notification Log"] = extra_notification_log.ExtraNotificationLog


def at_time(day, hour="10:00:00"):
	return day + " " + hour


def seed_site():
	today = nowdate()
	yesterday = (datetime.date.today() - datetime.timedelta(days=1)).strftime(DATE_FORMAT)
	FRAPPE.db.clear_docs()
	FRAPPE.db.users = {EMPLOYEE, READER, OWNER, EDITOR, ADMINISTRATOR}
	FRAPPE.ROLE_ASSIGNMENTS[EMPLOYEE] = ["Employee"]
	FRAPPE.ROLE_ASSIGNMENTS[READER] = ["Employee"]
	FRAPPE.SHARES = {("Date Notification", "Task", READER, "read")}
	store("Date Notification", {
		"name": "Task",
		"doctype_name": "Task",
		"enable": 1,
		"condition": None,
		"date_fields": [{
			"enable": 1,
			"label": "Due Datetime",
			"fieldname": "due_datetime",
			"fieldtype": "Datetime",
			"days_before_or_after": "Days Before",
			"days": 0,
			"is_child_field": 0,
			"doctype_name": "Task",
		}],
	})
	store("Date Notification", {
		"name": "Contract",
		"doctype_name": "Contract",
		"enable": 1,
		"condition": None,
		"date_fields": [{
			"enable": 1,
			"label": "Expiry",
			"fieldname": "exp_date",
			"fieldtype": "Datetime",
			"days_before_or_after": "Days Before",
			"days": 0,
			"is_child_field": 1,
			"doctype_name": "Contract Date",
		}],
	})
	store("Task", {
		"name": "TASK-TODAY",
		"due_datetime": at_time(today),
		"owner": OWNER,
		"modified_by": EDITOR,
	})
	store("Task", {
		"name": "TASK-YESTERDAY",
		"due_datetime": at_time(yesterday),
		"owner": OWNER,
		"modified_by": EDITOR,
	})
	store("Contract", {
		"name": "CON-1",
		"owner": OWNER,
		"modified_by": EDITOR,
	})
	store("Contract Date", {
		"name": "CD-1",
		"exp_date": at_time(today),
		"parent": "CON-1",
		"parenttype": "Contract",
		"owner": OWNER,
		"modified_by": EDITOR,
	})


def store(doctype, values):
	row = dict(values)
	row["doctype"] = doctype
	FRAPPE.db.docs[(doctype, row["name"])] = row


def logs(doctype):
	return FRAPPE.db.rows(doctype)


class TestDateAlertAuthorization(unittest.TestCase):
	def setUp(self):
		FRAPPE.flags.in_import = False
		FRAPPE.flags.in_patch = False
		FRAPPE.flags.in_test = False
		FRAPPE.flags.in_install = False
		FRAPPE.conf.rate_limit = None
		seed_site()

	def test_guest_is_rejected_before_any_log(self):
		with self.assertRaises(PermissionError):
			FRAPPE.dispatch_whitelisted_method("Guest", http_method="GET")
		self.assertEqual(logs("Extra Notification Log"), [])
		self.assertEqual(logs("Notification Log"), [])

	def test_signed_in_user_without_system_manager_cannot_trigger_daily_alerts(self):
		self.assertNotIn("System Manager", FRAPPE.get_roles(EMPLOYEE))
		for _ in range(2):
			try:
				FRAPPE.dispatch_whitelisted_method(EMPLOYEE, http_method="GET")
			except PermissionError:
				pass
		self.assertEqual(
			logs("Extra Notification Log"),
			[],
			"a signed-in user who is not System Manager wrote date-alert logs",
		)
		self.assertEqual(
			logs("Notification Log"),
			[],
			"a signed-in user who is not System Manager enqueued desk notifications",
		)

	def test_read_share_does_not_authorize_daily_alerts(self):
		# Reader can read the Task Date Notification and cannot read the Contract one.
		# Neither document may be alerted: a read share is not the daily job.
		self.assertTrue(FRAPPE.has_permission("Date Notification", "read", _dict(
			doctype="Date Notification", name="Task"
		), user=READER))
		self.assertFalse(FRAPPE.has_permission("Date Notification", "read", _dict(
			doctype="Date Notification", name="Contract"
		), user=READER))
		try:
			FRAPPE.dispatch_whitelisted_method(READER, http_method="GET")
		except PermissionError:
			pass
		written = [row.get("doc_name") for row in logs("Extra Notification Log")]
		self.assertEqual(written, [])
		self.assertEqual(logs("Notification Log"), [])

	def test_scheduler_notifies_each_matching_document_once_per_day(self):
		FRAPPE.run_scheduler_job()
		self.assert_one_alert_each()
		FRAPPE.run_scheduler_job()
		self.assert_one_alert_each()

	def assert_one_alert_each(self):
		extra = logs("Extra Notification Log")
		alerted = sorted(row.get("doc_name") for row in extra)
		self.assertEqual(alerted, ["CON-1", "TASK-TODAY"])
		self.assertTrue(all(row.get("type") == "Date" for row in extra))
		self.assertNotIn("TASK-YESTERDAY", alerted)

		notes = logs("Notification Log")
		self.assertEqual(len(notes), 4)
		by_document = {}
		for note in notes:
			self.assertEqual(note.get("type"), "Share")
			self.assertEqual(note.get("from_user"), ADMINISTRATOR)
			by_document.setdefault(note.get("document_name"), set()).add(note.get("for_user"))
		self.assertEqual(by_document, {
			"TASK-TODAY": {OWNER, EDITOR},
			"CON-1": {OWNER, EDITOR},
		})


if __name__ == "__main__":
	unittest.main()

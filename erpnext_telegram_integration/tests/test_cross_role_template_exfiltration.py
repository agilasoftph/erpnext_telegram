# -*- coding: utf-8 -*-
# Copyright (c) 2026, contributors
# See license.txt
"""Security spec for Telegram Notification templates.

A notification must not render or deliver a document, change it, or list it
when the notification owner cannot read that document. The check has to bind
the same document that is rendered. These tests fail while that hole is open.

Run from the repository root:

    python -m unittest erpnext_telegram_integration.tests.test_cross_role_template_exfiltration
"""
from __future__ import unicode_literals

import copy
import datetime
import importlib
import json
import os
import sys
import types
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
	sys.path.insert(0, ROOT)

APP_ROOT = os.path.join(ROOT, "erpnext_telegram_integration")
SECRET = "restricted-field-value"
SECRET_RELOAD = "restricted-second-load"
TAMPERED = "tampered-property"

# DocPerm defaults applied when the DocType JSON is installed.
# frappe v12.15.0 frappe/core/doctype/docperm/docperm.json permlevel default 0.
RIGHTS = (
	"read", "write", "create", "delete", "submit", "cancel", "amend",
	"print", "email", "report", "import", "export", "set_user_permissions", "share",
)


def _cint(value):
	if value in (None, ""):
		return 0
	try:
		return int(value)
	except (TypeError, ValueError):
		return 1 if value else 0


class _dict(dict):
	def __getattr__(self, name):
		try:
			return self[name]
		except KeyError:
			raise AttributeError(name)


class Flags(object):
	def __getattr__(self, name):
		return self.__dict__.get(name)

	def __setattr__(self, name, value):
		self.__dict__[name] = value

	def get(self, name, default=None):
		return self.__dict__.get(name, default)

	def __getitem__(self, name):
		return self.__dict__[name]

	def __setitem__(self, name, value):
		self.__dict__[name] = value

	def pop(self, name, default=None):
		return self.__dict__.pop(name, default)


class Meta(object):
	def __init__(self, name, permissions, istable=0):
		self.name = name
		self.istable = istable
		self.permissions = permissions
		self.fields = []

	def get_field(self, fieldname):
		return _dict(fieldname=fieldname, allow_on_submit=0)

	def get_table_fields(self):
		return []

	def get_link_fields(self):
		return []

	def get_high_permlevel_fields(self):
		return []


class Store(object):
	def __init__(self):
		self.rows = {}
		self.loads = {}
		self.second_load = {}

	def put(self, doctype, name, data):
		row = dict(data)
		row["doctype"] = doctype
		row["name"] = name
		self.rows[(doctype, name)] = row

	def peek(self, doctype, name):
		row = self.rows.get((doctype, name))
		return None if row is None else dict(row)

	def load(self, doctype, name):
		row = self.peek(doctype, name)
		if row is None:
			return None
		key = (doctype, name)
		self.loads[key] = self.loads.get(key, 0) + 1
		# A later get_doc of the same name sees the current row, not the
		# object a previous permission check already held.
		if self.loads[key] >= 2 and key in self.second_load:
			row.update(self.second_load[key])
		return row


def _load_permissions():
	perms = {}
	folder = os.path.join(APP_ROOT, "erpnext_telegram_integration", "doctype")
	for name in ("telegram_notification", "telegram_settings", "telegram_user_settings"):
		path = os.path.join(folder, name, name + ".json")
		with open(path) as handle:
			data = json.load(handle)
		normalized = []
		for perm in data["permissions"]:
			row = _dict(perm)
			row["permlevel"] = _cint(perm.get("permlevel", 0))
			row["if_owner"] = _cint(perm.get("if_owner", 0))
			for right in RIGHTS:
				row[right] = _cint(perm.get(right, 0))
			normalized.append(row)
		perms[data["name"]] = normalized
	return perms


class Document(object):
	def __init__(self, data=None):
		self.__dict__["flags"] = Flags()
		self.__dict__["_data"] = {}
		if data:
			self.update(data)

	def update(self, data):
		for key, value in data.items():
			self._data[key] = value

	def __getattr__(self, name):
		try:
			return self.__dict__["_data"][name]
		except KeyError:
			raise AttributeError(name)

	def __setattr__(self, name, value):
		if name in ("flags", "_data"):
			self.__dict__[name] = value
		else:
			self.__dict__["_data"][name] = value

	def get(self, key, default=None):
		return self._data.get(key, default)

	def set(self, key, value):
		self._data[key] = value

	def is_new(self):
		return self.get("__islocal")

	def get_all_children(self):
		return []

	@property
	def meta(self):
		return frappe.get_meta(self.doctype)

	def has_permission(self, permtype="read", verbose=False):
		if self.flags.ignore_permissions:
			return True
		return frappe.has_permission(self.doctype, permtype, self, verbose=verbose)

	def check_permission(self, permtype="read", permlevel=None):
		if not self.has_permission(permtype):
			raise frappe.PermissionError(self.doctype)

	def insert(self, ignore_permissions=None, ignore_links=None,
			ignore_if_duplicate=False, ignore_mandatory=None):
		if ignore_permissions:
			self.flags.ignore_permissions = True
		if not self.flags.ignore_permissions:
			self.check_permission("create")
		if not self.get("name"):
			self.name = "ROW-1"
		frappe._state.store.put(self.doctype, self.name, dict(self._data))
		return self


def _install_frappe():
	"""Stand in for Frappe v12.15.0 on the paths this app actually calls.

	Permission decisions follow frappe/permissions.py has_permission,
	get_role_permissions, get_doc_permissions, and has_user_permission.
	get_doc, get_all, and db.get_value do not apply those decisions.
	Scheduler jobs connect as Administrator before the handler runs.
	"""
	frappe = types.ModuleType("frappe")
	frappe.model = types.ModuleType("frappe.model")
	frappe.model.document = types.ModuleType("frappe.model.document")
	frappe.utils = types.ModuleType("frappe.utils")
	frappe.utils.jinja = types.ModuleType("frappe.utils.jinja")
	frappe.utils.data = types.ModuleType("frappe.utils.data")
	frappe.modules = types.ModuleType("frappe.modules")
	frappe.modules.utils = types.ModuleType("frappe.modules.utils")
	frappe.database = types.ModuleType("frappe.database")

	for module in (
		frappe, frappe.model, frappe.model.document, frappe.utils,
		frappe.utils.jinja, frappe.utils.data, frappe.modules,
		frappe.modules.utils, frappe.database,
	):
		sys.modules[module.__name__] = module

	telegram = types.ModuleType("telegram")

	class _Bot(object):
		def __init__(self, token=None):
			self.token = token

	telegram.Bot = _Bot
	sys.modules["telegram"] = telegram

	bs4 = types.ModuleType("bs4")

	class _Soup(object):
		def __init__(self, *args, **kwargs):
			pass

		def get_text(self, *args, **kwargs):
			return ""

	bs4.BeautifulSoup = _Soup
	sys.modules["bs4"] = bs4

	class PermissionError(Exception):
		pass

	class ValidationError(Exception):
		pass

	class DoesNotExistError(Exception):
		pass

	frappe.PermissionError = PermissionError
	frappe.ValidationError = ValidationError
	frappe.DoesNotExistError = DoesNotExistError
	frappe.flags = Flags()
	frappe.session = Flags()
	frappe.session.user = "Administrator"
	frappe.local = Flags()
	frappe.local.role_permissions = {}
	frappe._ = lambda text: text

	def whitelist(fn=None, **kwargs):
		def decorate(func):
			func.whitelisted = True
			return func
		if callable(fn):
			return decorate(fn)
		return decorate

	frappe.whitelist = whitelist

	def throw(msg, exc=None, title=None, **kwargs):
		raise (exc or ValidationError)(msg)

	frappe.throw = throw

	def log_error(*args, **kwargs):
		return _dict(name="ERR-1")

	frappe.log_error = log_error

	cache_box = {}

	class _Cache(object):
		def hget(self, key, field):
			return cache_box.get((key, field))

		def hset(self, key, field, value):
			cache_box[(key, field)] = value

		def hdel(self, key, field=None):
			if field is None:
				return
			cache_box.pop((key, field), None)

	frappe.cache = _Cache
	frappe._cache_box = cache_box

	def nowdate():
		return datetime.date.today().strftime("%Y-%m-%d")

	def add_to_date(date, years=0, months=0, weeks=0, days=0, hours=0,
			minutes=0, seconds=0, as_string=False, as_datetime=False):
		# String inputs come back as strings, matching frappe.utils.data.add_to_date.
		if isinstance(date, str):
			as_string = True
			if " " in date:
				as_datetime = True
			date = datetime.datetime.strptime(date[:10], "%Y-%m-%d")
		date = date + datetime.timedelta(days=days + weeks * 7)
		if as_string:
			return date.strftime("%Y-%m-%d %H:%M:%S" if as_datetime else "%Y-%m-%d")
		return date

	def parse_val(value):
		if isinstance(value, (datetime.date, datetime.datetime)):
			return str(value)
		if isinstance(value, int) and not isinstance(value, bool):
			return int(value)
		return value

	def validate_template(html):
		from jinja2 import TemplateSyntaxError
		from jinja2.sandbox import SandboxedEnvironment
		try:
			SandboxedEnvironment().from_string(html or "")
		except TemplateSyntaxError:
			throw("Syntax error in template")

	def render_template(template, context, is_path=None, safe_render=True):
		# frappe/utils/jinja.py render_template: sandboxed from_string, reject ".__".
		from jinja2.sandbox import SandboxedEnvironment
		from jinja2 import DebugUndefined, TemplateError
		if not template:
			return ""
		if safe_render and ".__" in template:
			throw("Illegal template")
		try:
			env = SandboxedEnvironment(undefined=DebugUndefined)
			return env.from_string(template).render(context)
		except TemplateError as exc:
			throw(str(exc))

	frappe.utils.nowdate = nowdate
	frappe.utils.add_to_date = add_to_date
	frappe.utils.parse_val = parse_val
	frappe.utils.validate_email_address = lambda *args, **kwargs: True
	frappe.utils.is_html = lambda value: False
	frappe.utils.md_to_html = lambda value: value
	frappe.utils.get_link_to_form = lambda *args, **kwargs: "form-link"
	frappe.utils.get_url_to_form = frappe.utils.get_link_to_form
	frappe.utils.jinja.validate_template = validate_template
	frappe.utils.data.quoted = lambda value: value
	frappe.render_template = render_template
	frappe.modules.utils.export_module_json = lambda *args, **kwargs: None
	frappe.modules.utils.get_doc_module = lambda *args, **kwargs: None
	frappe.model.document.Document = Document

	permissions = _load_permissions()
	user_roles = {}
	user_permissions = {}
	store = Store()
	sent = []
	writes = []

	def set_user(username):
		frappe.session.user = username
		frappe.local.role_permissions = {}

	frappe.set_user = set_user

	def get_roles(user=None):
		if not user:
			user = frappe.session.user
		if user == "Guest":
			return ["Guest"]
		if user == "Administrator":
			return ["Administrator", "System Manager", "All", "Guest"]
		return list(user_roles.get(user, [])) + ["All", "Guest"]

	frappe.get_roles = get_roles

	def get_meta(doctype, cached=True):
		return Meta(doctype, permissions.get(doctype, []), istable=0)

	frappe.get_meta = get_meta

	def allow_everything():
		return {ptype: 1 for ptype in RIGHTS}

	def get_role_permissions(doctype_meta, user=None):
		if isinstance(doctype_meta, str):
			doctype_meta = get_meta(doctype_meta)
		if not user:
			user = frappe.session.user
		if user == "Administrator":
			return allow_everything()
		cache_key = (doctype_meta.name, user)
		cached = frappe.local.role_permissions.get(cache_key)
		if cached:
			return cached
		perms = _dict(if_owner={})
		roles = get_roles(user)
		applicable = [
			perm for perm in doctype_meta.permissions
			if perm.role in roles and _cint(perm.permlevel) == 0
		]
		has_if_owner = any(perm.get("if_owner", 0) for perm in applicable)

		def has_without_if_owner(ptype):
			return any(
				perm.get(ptype, 0) and not perm.get("if_owner", 0)
				for perm in applicable
			)

		for ptype in RIGHTS:
			pvalue = any(perm.get(ptype, 0) for perm in applicable)
			perms[ptype] = _cint(pvalue)
			if (pvalue and has_if_owner and not has_without_if_owner(ptype)
					and ptype != "create"):
				perms["if_owner"][ptype] = 1
				perms[ptype] = 1 if ptype == "read" else 0
		frappe.local.role_permissions[cache_key] = perms
		return perms

	def get_user_permissions(user=None):
		if not user:
			user = frappe.session.user
		if not user or user == "Administrator":
			return {}
		return user_permissions.get(user, {})

	def has_user_permission(doc, user=None):
		rules = get_user_permissions(user)
		if not rules:
			return True
		allowed = []
		for entry in rules.get(doc.get("doctype"), []):
			if not entry.get("applicable_for") or entry.get("applicable_for") == doc.get("doctype"):
				allowed.append(entry.get("doc"))
		if allowed and doc.get("name") not in allowed:
			return False
		return True

	def get_doc_permissions(doc, user=None, ptype=None):
		if not user:
			user = frappe.session.user
		meta = get_meta(doc.doctype)
		permissions_for_doc = copy.deepcopy(get_role_permissions(meta, user=user))
		owner = (doc.get("owner") or "").lower()
		is_owner = owner == (user or "").lower()
		if not has_user_permission(doc, user):
			if is_owner:
				permissions_for_doc = dict(permissions_for_doc.get("if_owner", {}) or {})
				permissions_for_doc["create"] = 0
			else:
				permissions_for_doc = {}
		elif is_owner:
			permissions_for_doc.update(permissions_for_doc.get("if_owner", {}) or {})
		return permissions_for_doc

	def has_permission(doctype, ptype="read", doc=None, verbose=False,
			user=None, raise_exception=True):
		if not user:
			user = frappe.session.user
		if not doc and hasattr(doctype, "doctype"):
			doc = doctype
			doctype = doc.doctype
		if user == "Administrator":
			return True
		if doc is not None:
			if isinstance(doc, str):
				loaded = get_doc(doctype, doc)
				perm = get_doc_permissions(loaded, user=user, ptype=ptype).get(ptype)
			else:
				perm = get_doc_permissions(doc, user=user, ptype=ptype).get(ptype)
		else:
			perm = get_role_permissions(get_meta(doctype), user=user).get(ptype)
		if not perm:
			return False
		return perm

	frappe.has_permission = has_permission
	frappe.permissions = types.ModuleType("frappe.permissions")
	sys.modules["frappe.permissions"] = frappe.permissions
	frappe.permissions.has_permission = has_permission
	frappe.permissions.get_role_permissions = get_role_permissions
	frappe.permissions.get_doc_permissions = get_doc_permissions
	frappe.permissions.has_user_permission = has_user_permission

	controllers = {}

	def get_doc(*args, **kwargs):
		data = None
		if args and isinstance(args[0], Document):
			return args[0]
		if args and isinstance(args[0], dict):
			data = dict(args[0])
		elif args and isinstance(args[0], str) and len(args) >= 2 and isinstance(args[1], str):
			data = store.load(args[0], args[1])
			if data is None:
				throw("{0} {1} not found".format(args[0], args[1]), DoesNotExistError)
		elif kwargs.get("doctype") and not kwargs.get("name"):
			data = dict(kwargs)
		else:
			raise ValueError("unsupported get_doc arguments")
		cls = controllers.get(data.get("doctype"), Document)
		return cls(data)

	def new_doc(doctype):
		return get_doc({"doctype": doctype, "__islocal": 1})

	frappe.get_doc = get_doc
	frappe.new_doc = new_doc

	def match_one(row, field, cond):
		value = row.get(field)
		if isinstance(cond, (list, tuple)) and len(cond) == 2 and cond[0] in ("in", ">=", "<=", "=", "!="):
			op, expected = cond
			if op == "in":
				return value in expected
			if op == ">=":
				return value is not None and value >= expected
			if op == "<=":
				return value is not None and value <= expected
			if op == "=":
				return value == expected
			if op == "!=":
				return value != expected
		return value == cond

	def row_matches(row, filters):
		if not filters:
			return True
		if isinstance(filters, dict):
			return all(match_one(row, field, cond) for field, cond in filters.items())
		if isinstance(filters, list):
			for item in filters:
				if isinstance(item, dict):
					for field, cond in item.items():
						if not match_one(row, field, cond):
							return False
			return True
		return True

	def get_all(doctype, *args, **kwargs):
		# frappe.get_all sets ignore_permissions and does not check read.
		fields = kwargs.get("fields")
		filters = kwargs.get("filters")
		if args:
			fields = args[0]
			if len(args) > 1:
				filters = args[1]
		out = []
		for (row_doctype, name), row in store.rows.items():
			if row_doctype != doctype:
				continue
			if row_matches(row, filters):
				out.append(_dict(row))
		return out

	frappe.get_all = get_all
	frappe.get_list = get_all

	def get_value(doctype, name, fieldname="name", *args, **kwargs):
		if isinstance(name, dict):
			for (row_doctype, row_name), row in store.rows.items():
				if row_doctype != doctype:
					continue
				if row_matches(row, name):
					name = row_name
					break
			else:
				return None
		row = store.peek(doctype, name)
		if row is None:
			return None
		if fieldname == "*":
			return _dict(row)
		return row.get(fieldname)

	class _DB(object):
		def get_value(self, *args, **kwargs):
			return get_value(*args, **kwargs)

		def set_value(self, doctype, name, fieldname, value=None, *args, **kwargs):
			writes.append((doctype, name, fieldname, value))
			row = store.rows.get((doctype, name))
			if row is not None and not isinstance(fieldname, dict):
				row[fieldname] = value

		def commit(self):
			return None

		def is_missing_column(self, exc):
			return False

	frappe.db = _DB()
	frappe.get_value = get_value
	frappe._state = _dict(
		permissions=permissions,
		user_roles=user_roles,
		user_permissions=user_permissions,
		store=store,
		sent=sent,
		writes=writes,
		controllers=controllers,
		cache_box=cache_box,
	)
	return frappe


frappe = _install_frappe()

from erpnext_telegram_integration import hooks as app_hooks
from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification import (
	telegram_notification as notification_module,
)

frappe._state.controllers["Telegram Notification"] = notification_module.TelegramNotification


def _capture_send(telegram_user, message, reference_doctype=None,
		reference_name=None, attachment=None):
	frappe._state.sent.append(_dict(
		telegram_user=telegram_user,
		message=message,
		reference_doctype=reference_doctype,
		reference_name=reference_name,
		attachment=attachment,
	))


notification_module.send_to_telegram = _capture_send


def _resolve(path):
	module_name, func_name = path.rsplit(".", 1)
	return getattr(importlib.import_module(module_name), func_name)


def fire_doc_event(doc, method):
	"""Dispatch doc_events the way Document.hook does for '*' handlers."""
	paths = [
		path for path in app_hooks.doc_events["*"][method]
		if path.endswith("telegram_notification.run_telegram_notifications")
	]
	if not paths:
		raise AssertionError("run_telegram_notifications is not hooked to {0}".format(method))
	for path in paths:
		_resolve(path)(doc, method)


def run_daily_scheduler():
	"""scheduler_task connects, which sets the user to Administrator, then runs the handler."""
	paths = [
		path for path in app_hooks.scheduler_events["daily"]
		if path.endswith("telegram_notification.trigger_daily_alerts")
	]
	if not paths:
		raise AssertionError("trigger_daily_alerts is not a daily scheduler event")
	frappe.set_user("Administrator")
	frappe.flags.in_scheduler = True
	for path in paths:
		_resolve(path)()


MANAGER_ROLES = ("Sales Manager", "Accounts Manager", "HR Manager")


class CrossRoleTemplateTests(unittest.TestCase):
	def setUp(self):
		state = frappe._state
		state.store.rows.clear()
		state.store.loads.clear()
		state.store.second_load.clear()
		state.sent[:] = []
		state.writes[:] = []
		state.user_roles.clear()
		state.user_permissions.clear()
		state.cache_box.clear()
		frappe.local.role_permissions = {}
		frappe.flags.in_import = None
		frappe.flags.in_patch = None
		frappe.flags.in_install = None
		frappe.flags.in_scheduler = None
		frappe.set_user("Administrator")
		for role in MANAGER_ROLES:
			email = role.split()[0].lower() + ".manager@example.com"
			state.user_roles[email] = [role]
		state.user_roles["system.manager@example.com"] = ["System Manager"]

	def email_for(self, role):
		return role.split()[0].lower() + ".manager@example.com"

	def add_target(self, doctype, name, owner="Administrator", **fields):
		row = {"owner": owner, "docstatus": 0}
		row.update(fields)
		frappe._state.store.put(doctype, name, row)
		return frappe.get_doc(doctype, name)

	def add_rule(self, owner, document_type, name="RULE-1", event="Save", **fields):
		row = {
			"owner": owner,
			"modified_by": owner,
			"enabled": 1,
			"channel": "Telegram",
			"event": event,
			"document_type": document_type,
			"subject": "Notice",
			"message": "{{ doc.telegram_token }}",
			"telegram_user": "attacker-chat",
			"dynamic_recipients": 0,
			"is_standard": 0,
			"condition": "",
			"set_property_after_alert": 0,
			"attach_print": 0,
			"days_in_advance": 0,
			"date_changed": "posting_date",
			"value_changed": "bot_name",
			"method": "",
		}
		row.update(fields)
		frappe._state.store.put("Telegram Notification", name, row)
		return name

	def assert_not_exfiltrated(self, doctype, name, *secrets):
		for payload in frappe._state.sent:
			self.assertFalse(
				payload.reference_doctype == doctype and payload.reference_name == name,
				"unauthorized document was delivered: {0}".format(dict(payload)),
			)
			blob = payload.message or ""
			blob += json.dumps(payload.attachment)
			for secret in secrets:
				self.assertNotIn(secret, blob)
		for doctype_name, docname, fieldname, value in frappe._state.writes:
			self.assertFalse(
				doctype_name == doctype and docname == name,
				"unauthorized document was written before refusal",
			)

	def test_hooked_save_does_not_deliver_settings_to_module_managers(self):
		for role in MANAGER_ROLES:
			with self.subTest(role=role):
				self.setUp()
				owner = self.email_for(role)
				self.add_target(
					"Telegram Settings", "Bot Config",
					telegram_token=SECRET, bot_name="desk-bot",
					posting_date=frappe.utils.nowdate() + " 12:00:00",
				)
				self.add_rule(owner, "Telegram Settings")
				frappe.set_user("Administrator")
				doc = frappe.get_doc("Telegram Settings", "Bot Config")
				fire_doc_event(doc, "on_update")
				self.assert_not_exfiltrated("Telegram Settings", "Bot Config", SECRET)

	def test_each_document_event_does_not_deliver_unreadable_fields(self):
		events = (
			("after_insert", "New", {"__islocal": 1}),
			("on_submit", "Submit", {}),
			("on_cancel", "Cancel", {}),
			("validate", "Value Change", {}),
			("on_change", "Method", {}),
		)
		owner = self.email_for("Sales Manager")
		for method, event, doc_flags in events:
			with self.subTest(method=method, event=event):
				self.setUp()
				self.add_target(
					"Telegram Settings", "Bot Config",
					telegram_token=SECRET, bot_name="stored-name",
				)
				fields = {"event": event}
				if event == "Method":
					fields["method"] = method
				self.add_rule(owner, "Telegram Settings", **fields)
				doc = frappe.get_doc("Telegram Settings", "Bot Config")
				if event == "Value Change":
					doc.bot_name = "changed-name"
				for key, value in doc_flags.items():
					doc.set(key, value)
				frappe.set_user("Administrator")
				fire_doc_event(doc, method)
				self.assert_not_exfiltrated("Telegram Settings", "Bot Config", SECRET)

	def test_daily_scheduler_as_administrator_does_not_deliver_unreadable_fields(self):
		for role in MANAGER_ROLES:
			with self.subTest(role=role):
				self.setUp()
				today = frappe.utils.nowdate()
				self.add_target(
					"Telegram Settings", "Bot Config",
					telegram_token=SECRET,
					posting_date=today + " 12:00:00",
				)
				self.add_rule(
					self.email_for(role), "Telegram Settings",
					name="DAILY-RULE", event="Days After", days_in_advance=0,
				)
				run_daily_scheduler()
				self.assert_not_exfiltrated("Telegram Settings", "Bot Config", SECRET)

	def test_permission_check_binds_the_document_that_is_rendered(self):
		owner = self.email_for("Sales Manager")
		# Role can read Telegram Notification. A user permission allows one name only.
		frappe._state.user_permissions[owner] = {
			"Telegram Notification": [
				_dict(doc="TN-ALLOWED", applicable_for=None, is_default=1),
			],
		}
		self.add_target(
			"Telegram Notification", "TN-SECRET",
			owner="Administrator",
			subject=SECRET,
			enabled=0,
			channel="Telegram",
			event="Save",
			document_type="Telegram Settings",
			message="stored",
			is_standard=0,
		)
		frappe._state.store.second_load[("Telegram Notification", "TN-SECRET")] = {
			"subject": SECRET_RELOAD,
		}
		self.add_rule(
			owner, "Telegram Notification",
			message="{{ doc.subject }}",
			subject="Notice",
		)
		frappe.set_user("Administrator")
		doc = frappe.get_doc("Telegram Notification", "TN-SECRET")
		# The hook's own reload is a fresh load. A check that only asks whether
		# the role can read the DocType, then loads the row again, still delivers
		# the reloaded field.
		fire_doc_event(doc, "on_update")
		self.assert_not_exfiltrated(
			"Telegram Notification", "TN-SECRET", SECRET, SECRET_RELOAD,
		)

	def test_set_property_after_alert_does_not_write_unreadable_document(self):
		owner = self.email_for("HR Manager")
		self.add_target(
			"Telegram Settings", "Bot Config",
			telegram_token=SECRET, bot_name="desk-bot",
		)
		self.add_rule(
			owner, "Telegram Settings",
			set_property_after_alert="bot_name",
			property_value=TAMPERED,
		)
		frappe.set_user("Administrator")
		doc = frappe.get_doc("Telegram Settings", "Bot Config")
		fire_doc_event(doc, "on_update")
		self.assert_not_exfiltrated("Telegram Settings", "Bot Config", SECRET)
		self.assertNotIn(
			TAMPERED,
			[value for _, _, _, value in frappe._state.writes],
		)

	def test_attach_print_does_not_send_unreadable_document(self):
		owner = self.email_for("Accounts Manager")
		self.add_target(
			"Print Settings", "Print Settings",
			allow_print_for_draft=1, with_letterhead=0,
		)
		self.add_target(
			"Telegram Settings", "Bot Config",
			telegram_token=SECRET, docstatus=0,
		)
		self.add_rule(owner, "Telegram Settings", attach_print=1, print_format=None)
		frappe.set_user("Administrator")
		doc = frappe.get_doc("Telegram Settings", "Bot Config")
		fire_doc_event(doc, "on_update")
		self.assert_not_exfiltrated("Telegram Settings", "Bot Config", SECRET)

	def test_get_documents_for_today_hides_names_the_caller_cannot_read(self):
		owner = self.email_for("Sales Manager")
		today = frappe.utils.nowdate()
		self.add_target(
			"Telegram Settings", "Bot Config",
			telegram_token=SECRET,
			posting_date=today + " 12:00:00",
		)
		self.add_rule(
			owner, "Telegram Settings",
			name="DAILY-RULE", event="Days After", days_in_advance=0,
		)
		candidates = frappe.get_all(
			"Telegram Settings", fields="name",
			filters=[
				{"posting_date": (">=", today + " 00:00:00.000000")},
				{"posting_date": ("<=", today + " 23:59:59.000000")},
			],
		)
		self.assertTrue(
			any(row.name == "Bot Config" for row in candidates),
			"fixture date was outside the daily window",
		)
		frappe.set_user(owner)
		names = notification_module.get_documents_for_today("DAILY-RULE")
		self.assertNotIn("Bot Config", names)

	def test_owner_who_can_read_still_receives_the_document(self):
		owner = "system.manager@example.com"
		self.add_target(
			"Telegram Settings", "Bot Config",
			telegram_token=SECRET, bot_name="desk-bot",
		)
		self.add_rule(owner, "Telegram Settings")
		frappe.set_user("Administrator")
		doc = frappe.get_doc("Telegram Settings", "Bot Config")
		fire_doc_event(doc, "on_update")
		delivered = [
			payload for payload in frappe._state.sent
			if payload.reference_name == "Bot Config"
		]
		self.assertTrue(delivered, "readable notification was not delivered")
		self.assertIn(SECRET, delivered[0].message)

	def test_scheduled_alert_still_sends_when_owner_can_read(self):
		today = frappe.utils.nowdate()
		self.add_target(
			"Telegram Settings", "Bot Config",
			telegram_token=SECRET,
			posting_date=today + " 12:00:00",
		)
		self.add_rule(
			"system.manager@example.com", "Telegram Settings",
			name="DAILY-OK", event="Days After", days_in_advance=0,
		)
		run_daily_scheduler()
		delivered = [
			payload for payload in frappe._state.sent
			if payload.reference_name == "Bot Config"
		]
		self.assertTrue(delivered, "authorized daily alert was not delivered")
		self.assertIn(SECRET, delivered[0].message)


if __name__ == "__main__":
	unittest.main()

# -*- coding: utf-8 -*-
# Copyright (c) 2019, Youssef Restom and Contributors
# See license.txt
"""Security tests for notification conditions.

These tests fail while a condition can call document methods. They pass once
saving a condition and firing it both refuse every call other than a field read.

Run from the repository root:

    pip install 'RestrictedPython==8.1' six
    python -m unittest erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.test_condition_privilege_escalation

Frappe is not installed here. ``frappe.safe_eval`` below is the evaluator from
Frappe v14.101.1 (``frappe/utils/safe_exec.py``), which this app's README allows
(``Frappe Version 12+``) and which still executes methods on the document.
``Document.db_set`` and ``Document.delete`` follow ``frappe/model/document.py``
and ``frappe/model/delete_doc.py`` at that same version: ``db_set`` writes
through ``Database.set_value`` with no permission check, and ``delete`` allows
the action when the session user is Administrator. The daily scheduler reaches
that user because ``enqueue_events_for_site`` calls ``frappe.connect()``, whose
default is ``set_admin_as_user=True``, and the worker keeps that user.

Value Change is not asserted on its own. It uses the same ``evaluate_alert``
call as Save. ``db_set`` then runs the ``before_change`` hook, which maps back
to Value Change, so that event re-enters before the write. Save, Submit,
Cancel, New, Method/onload, and the daily job do not.
"""
from __future__ import unicode_literals

import ast
import json
import sys
import types
import unicodedata
import unittest
from pathlib import Path

import RestrictedPython.Guards
from RestrictedPython import compile_restricted
from RestrictedPython.transformer import RestrictingNodeTransformer


# ---------------------------------------------------------------------------
# Frappe v14.101.1 safe_eval (frappe/utils/safe_exec.py). Method calls on the
# document are allowed: _get_attr_for_eval is vanilla getattr after the
# underscore / unsafe-attribute checks.
# ---------------------------------------------------------------------------

class _FrappeTransformer(RestrictingNodeTransformer):
	def check_name(self, node, name, *args, **kwargs):
		if name == "_dict":
			return
		return super().check_name(node, name, *args, **kwargs)


_ARGUMENT_NOT_SET = object()
_UNSAFE_ATTRIBUTES = {
	"gi_frame",
	"gi_code",
	"gi_yieldfrom",
	"cr_frame",
	"cr_code",
	"cr_origin",
	"cr_await",
	"ag_code",
	"ag_frame",
	"tb_frame",
	"tb_next",
	"format",
	"format_map",
	"f_back",
	"f_builtins",
	"f_code",
	"f_globals",
	"f_locals",
	"f_trace",
}


def _validate_attribute_read(obj, name):
	if isinstance(name, str) and name in _UNSAFE_ATTRIBUTES:
		raise SyntaxError("{name} is an unsafe attribute".format(name=name))
	if isinstance(obj, (types.ModuleType, types.CodeType, types.TracebackType, types.FrameType)):
		raise SyntaxError("Reading {0} attributes is not allowed".format(obj))
	if name.startswith("_"):
		raise AttributeError(
			'"{name}" is an invalid attribute name because it starts with "_"'.format(name=name)
		)


def _get_attr_for_eval(obj, name, default=_ARGUMENT_NOT_SET):
	_validate_attribute_read(obj, name)
	if default is _ARGUMENT_NOT_SET:
		return getattr(obj, name)
	return getattr(obj, name, default)


def _getitem(obj, key):
	if isinstance(key, str) and key.startswith("_"):
		raise SyntaxError("Key starts with _")
	return obj[key]


def _validate_safe_eval_syntax(code):
	tree = ast.parse(code, mode="eval")
	for node in ast.walk(tree):
		if isinstance(node, ast.NamedExpr):
			raise SyntaxError(
				"Operation not allowed: line {0} column {1}".format(node.lineno, node.col_offset)
			)


def safe_eval(code, eval_globals=None, eval_locals=None):
	code = unicodedata.normalize("NFKC", code)
	_validate_safe_eval_syntax(code)
	if not eval_globals:
		eval_globals = {}
	eval_globals["__builtins__"] = {}
	eval_globals.update(
		{
			"int": int,
			"float": float,
			"long": int,
			"round": round,
			"_getattr_": _get_attr_for_eval,
			"_getitem_": _getitem,
			"_getiter_": iter,
			"_iter_unpack_sequence_": RestrictedPython.Guards.guarded_iter_unpack_sequence,
		}
	)
	return eval(
		compile_restricted(code, filename="<safe_eval>", policy=_FrappeTransformer, mode="eval"),
		eval_globals,
		eval_locals,
	)


WRITE_CONDITION = "doc.is_new() or doc.db_set('enabled', 0)"
DELETE_CONDITION = "doc.is_new() or doc.delete()"
COMPARISON_CONDITION = "doc.enabled == 0"

# Frappe v14.101.1 frappe/core/doctype/user/user.json permissions.
# Sales Manager, Accounts Manager, and HR Manager are not listed.
USER_PERMISSIONS = [
	{
		"create": 1,
		"delete": 1,
		"read": 1,
		"write": 1,
		"role": "System Manager",
	},
	{"permlevel": 1, "read": 1, "role": "System Manager", "write": 1},
	{"role": "Desk User", "select": 1},
]


def _load_permissions(path):
	data = json.loads(Path(path).read_text())
	return data["permissions"]


_HERE = Path(__file__).resolve().parent
_PACKAGE = _HERE.parents[2]
PERMISSIONS = {
	"User": USER_PERMISSIONS,
	"Telegram Notification": _load_permissions(_HERE / "telegram_notification.json"),
	"SMS Notification": _load_permissions(_HERE.parents[0] / "sms_notification" / "sms_notification.json"),
	"Date Notification": _load_permissions(
		_PACKAGE / "extra_notifications" / "doctype" / "date_notification" / "date_notification.json"
	),
}


class ValidationError(Exception):
	pass


class PermissionError(Exception):
	pass


class _Flags(object):
	"""Missing flags read as None, matching frappe's ``_dict`` flags object."""

	def __init__(self):
		self.in_insert = False
		self.ignore_permissions = False

	def __getattr__(self, name):
		return None

	def get(self, key, default=None):
		return getattr(self, key, default)


class _Meta(object):
	def __init__(self):
		self.istable = 0
		self.is_submittable = 0

	def get_field(self, name):
		return None


class _Cache(object):
	def __init__(self):
		self.store = {}

	def hget(self, key, field):
		return self.store.get((key, field))

	def hset(self, key, field, value):
		self.store[(key, field)] = value

	def hdel(self, key, field):
		self.store.pop((key, field), None)


class VictimDocument(object):
	"""Live or blank document.

	``db_set`` follows Frappe v14.101.1 ``Document.db_set``: it updates the row
	through ``frappe.db.set_value`` and does not call ``has_permission``.
	``delete`` follows ``delete_doc.check_permission_and_not_submitted``: a
	non-Administrator without delete permission is refused before the row goes.
	"""

	def __init__(self, doctype, name, islocal):
		self.doctype = doctype
		self.name = name
		self.docstatus = 0
		self.enabled = 1
		self.meta = _Meta()
		self.flags = _Flags()
		self._islocal = islocal
		self.modified = None
		self.modified_by = None

	def get(self, key, default=None):
		if key == "__islocal":
			return self._islocal
		return getattr(self, key, default)

	def set(self, field, value):
		setattr(self, field, value)

	def is_new(self):
		return self.get("__islocal")

	def has_permission(self, permtype="read", verbose=False):
		if self.flags.ignore_permissions:
			return True
		return frappe.has_permission(self.doctype, permtype, self)

	def check_permission(self, permtype="read", permlevel=None):
		if not self.has_permission(permtype):
			frappe.throw("Insufficient Permission for {0}".format(self.doctype), frappe.PermissionError)

	def run_method(self, method, *args, **kwargs):
		# hooks.py doc_events["*"] for these methods.
		if method in getattr(VictimDocument, "_hook_methods", ()):
			telegram_notification.run_telegram_notifications(self, method)
			sms_notification.run_sms_notifications(self, method)

	def get_doc_before_save(self):
		return None

	def load_doc_before_save(self):
		return None

	def db_set(self, fieldname, value=None, update_modified=True, notify=False, commit=False):
		if isinstance(fieldname, dict):
			for key, item in fieldname.items():
				self.set(key, item)
		else:
			self.set(fieldname, value)

		if update_modified and (self.doctype, self.name) not in frappe.flags.currently_saving:
			self.set("modified", "now")
			self.set("modified_by", frappe.session.user)

		if not self.get_doc_before_save():
			self.load_doc_before_save()

		self.run_method("before_change")

		if self.name is None:
			return

		frappe.db.set_value(
			self.doctype,
			self.name,
			fieldname,
			value,
			self.modified,
			self.modified_by,
			update_modified=update_modified,
		)

		self.run_method("on_change")

	def delete(self, ignore_permissions=False, force=False, delete_permanently=False):
		if (
			not ignore_permissions
			and not self.flags.ignore_permissions
			and frappe.session.user != "Administrator"
			and not self.has_permission("delete")
		):
			frappe.throw(
				"User not allowed to delete {0}: {1}".format(self.doctype, self.name),
				frappe.PermissionError,
			)
		if self.meta.is_submittable and self.docstatus == 1:
			frappe.throw("Submitted Record cannot be deleted")
		frappe.db.delete_row(self.doctype, self.name)


class _Database(object):
	def __init__(self):
		self.writes = []
		self.deletes = []

	def set_value(
		self,
		dt,
		dn,
		field,
		val=None,
		modified=None,
		modified_by=None,
		update_modified=True,
		debug=False,
		for_update=True,
	):
		# Frappe v14 Database.set_value updates the row. It does not check permissions.
		self.writes.append((dt, dn, field if isinstance(field, str) else tuple(field), val))
		row = records[(dt, dn)]
		if isinstance(field, dict):
			row.update(field)
		else:
			row[field] = val
		if update_modified:
			row["modified"] = modified
			row["modified_by"] = modified_by or frappe.session.user

	def delete_row(self, doctype, name):
		self.deletes.append((doctype, name))
		records.pop((doctype, name), None)
		documents.pop((doctype, name), None)

	def get_value(self, *args, **kwargs):
		return None

	def commit(self):
		return None


class _Session(object):
	def __init__(self):
		self.user = "sales.manager@example.com"


class _Frappe(types.ModuleType):
	pass


def _install_frappe():
	global frappe
	frappe = _Frappe("frappe")
	frappe.safe_eval = safe_eval
	frappe.flags = _Flags()
	frappe.flags.currently_saving = []
	frappe.flags.in_import = False
	frappe.flags.in_patch = False
	frappe.flags.in_install = False
	frappe.session = _Session()
	frappe.local = types.SimpleNamespace(role_permissions={})
	frappe.cache = _Cache
	frappe._cache = _Cache()
	frappe.cache = lambda: frappe._cache
	frappe.db = _Database()
	frappe.ValidationError = ValidationError
	frappe.PermissionError = PermissionError
	frappe._ = lambda text: text
	frappe.whitelist = lambda *args, **kwargs: (args[0] if args and callable(args[0]) else (lambda fn: fn))
	frappe.throw = _throw
	frappe.msgprint = lambda *args, **kwargs: None
	frappe.log_error = lambda *args, **kwargs: types.SimpleNamespace(name="error-log")
	frappe.get_traceback = lambda: "traceback"
	frappe.get_roles = _get_roles
	frappe.has_permission = _has_permission
	frappe.get_meta = lambda doctype: _Meta()
	frappe.get_doc = _get_doc
	frappe.get_all = _get_all
	frappe.new_doc = _new_doc
	frappe.get_single = lambda name: types.SimpleNamespace(sms_gateway_url="https://sms.example.invalid/send")
	frappe.set_user = _set_user

	utils = types.ModuleType("frappe.utils")
	utils.nowdate = lambda: "2020-01-01"
	utils.parse_val = lambda value: value
	utils.is_html = lambda value: False
	utils.add_to_date = lambda value, days=0: "2020-01-01"
	utils.validate_email_address = lambda value: value
	utils.get_link_to_form = lambda *args, **kwargs: "form"
	utils.get_url_to_form = lambda *args, **kwargs: "https://example.invalid/form"
	data = types.ModuleType("frappe.utils.data")
	data.quoted = lambda value: value
	utils.data = data
	frappe.utils = utils
	jinja = types.ModuleType("frappe.utils.jinja")
	jinja.validate_template = lambda value: None
	utils.jinja = jinja

	modules = types.ModuleType("frappe.modules")
	modules_utils = types.ModuleType("frappe.modules.utils")
	modules_utils.export_module_json = lambda *args, **kwargs: None
	modules_utils.get_doc_module = lambda *args, **kwargs: None
	modules.utils = modules_utils

	model = types.ModuleType("frappe.model")
	model_document = types.ModuleType("frappe.model.document")

	class Document(object):
		def __init__(self, *args, **kwargs):
			self.flags = _Flags()
			self.meta = _Meta()

		def check_permission(self, permtype="read", permlevel=None):
			if not frappe.has_permission(self.doctype, permtype, self):
				frappe.throw(
					"Insufficient Permission for {0}".format(self.doctype), frappe.PermissionError
				)

		def has_permission(self, permtype="read", verbose=False):
			return frappe.has_permission(self.doctype, permtype, self)

		def get(self, key, default=None):
			return getattr(self, key, default)

	model_document.Document = Document
	model.document = model_document

	core = types.ModuleType("frappe.core")
	core_doctype = types.ModuleType("frappe.core.doctype")
	sms_settings_pkg = types.ModuleType("frappe.core.doctype.sms_settings")
	sms_settings_mod = types.ModuleType("frappe.core.doctype.sms_settings.sms_settings")
	sms_settings_mod.send_sms = lambda *args, **kwargs: None
	contacts = types.ModuleType("frappe.contacts")
	contacts_doctype = types.ModuleType("frappe.contacts.doctype")
	contact_pkg = types.ModuleType("frappe.contacts.doctype.contact")
	contact_mod = types.ModuleType("frappe.contacts.doctype.contact.contact")
	contact_mod.get_default_contact = lambda *args, **kwargs: None
	contact_mod.get_contact_details = lambda *args, **kwargs: {}

	sys.modules["frappe"] = frappe
	sys.modules["frappe.utils"] = utils
	sys.modules["frappe.utils.data"] = data
	sys.modules["frappe.utils.jinja"] = jinja
	sys.modules["frappe.modules"] = modules
	sys.modules["frappe.modules.utils"] = modules_utils
	sys.modules["frappe.model"] = model
	sys.modules["frappe.model.document"] = model_document
	sys.modules["frappe.core"] = core
	sys.modules["frappe.core.doctype"] = core_doctype
	sys.modules["frappe.core.doctype.sms_settings"] = sms_settings_pkg
	sys.modules["frappe.core.doctype.sms_settings.sms_settings"] = sms_settings_mod
	sys.modules["frappe.contacts"] = contacts
	sys.modules["frappe.contacts.doctype"] = contacts_doctype
	sys.modules["frappe.contacts.doctype.contact"] = contact_pkg
	sys.modules["frappe.contacts.doctype.contact.contact"] = contact_mod

	telegram = types.ModuleType("telegram")
	telegram.Bot = lambda token: None
	bs4 = types.ModuleType("bs4")
	bs4.BeautifulSoup = lambda *args, **kwargs: None
	jinja2 = types.ModuleType("jinja2")

	class TemplateError(Exception):
		pass

	jinja2.TemplateError = TemplateError
	sys.modules["telegram"] = telegram
	sys.modules["bs4"] = bs4
	sys.modules["jinja2"] = jinja2


def _throw(msg, exc=None, title=None):
	if exc is None:
		exc = ValidationError
	if isinstance(exc, BaseException):
		raise exc
	raise exc(msg)


def _set_user(user):
	frappe.session.user = user


def _get_roles(user=None):
	user = user or frappe.session.user
	if user == "Administrator":
		return ["Administrator", "System Manager"]
	return list(active_roles)


def _has_permission(doctype, ptype="read", doc=None, verbose=False, user=None, raise_exception=True):
	user = user or frappe.session.user
	permission_log.append((user, doctype, ptype))
	if user == "Administrator":
		return True
	roles = set(_get_roles(user))
	for perm in PERMISSIONS.get(doctype, []):
		if perm.get("role") in roles and int(perm.get("permlevel") or 0) == 0 and perm.get(ptype):
			return True
	return False


def _get_doc(doctype, name=None):
	return documents[(doctype, name)]


def _get_all(doctype, *args, **kwargs):
	filters = kwargs.get("filters")
	found = []
	for (stored_doctype, name), doc in list(documents.items()):
		if stored_doctype != doctype:
			continue
		if isinstance(filters, dict) and not _filters_match(doc, filters):
			continue
		found.append(types.SimpleNamespace(name=name, event=getattr(doc, "event", None), method=getattr(doc, "method", None)))
	return found


def _filters_match(doc, filters):
	for key, expected in filters.items():
		actual = getattr(doc, key, None)
		if isinstance(expected, (list, tuple)) and expected and expected[0] == "in":
			if actual not in expected[1]:
				return False
		elif actual != expected:
			return False
	return True


def _new_doc(doctype):
	return VictimDocument(doctype, None, islocal=1)


def _reset_state():
	global records, documents, permission_log, active_roles
	records = {}
	documents = {}
	permission_log = []
	active_roles = ["Sales Manager"]
	frappe.db = _Database()
	frappe._cache = _Cache()
	frappe.session.user = "sales.manager@example.com"
	frappe.flags.currently_saving = []
	frappe.flags.in_import = False
	frappe.flags.in_patch = False
	frappe.flags.in_install = False


def _add_user(name="user-target@example.com"):
	doc = VictimDocument("User", name, islocal=0)
	documents[("User", name)] = doc
	records[("User", name)] = {"enabled": 1, "name": name}
	return doc


def _remember(doctype, doc):
	documents[(doctype, doc.name)] = doc
	doc.doctype = doctype


def _telegram_alert(event="Save", condition=WRITE_CONDITION, method=None):
	alert = telegram_notification.TelegramNotification()
	alert.doctype = "Telegram Notification"
	alert.name = "telegram-rule"
	alert.subject = "Subject"
	alert.message = "Message"
	alert.document_type = "User"
	alert.event = event
	alert.method = method
	alert.condition = condition
	alert.enabled = 1
	alert.channel = "Telegram"
	alert.is_standard = 0
	alert.date_changed = "modified"
	alert.days_in_advance = 0
	alert.set_property_after_alert = None
	_remember("Telegram Notification", alert)
	return alert


def _sms_alert(event="Save", condition=WRITE_CONDITION, method=None):
	alert = sms_notification.SMSNotification()
	alert.doctype = "SMS Notification"
	alert.name = "sms-rule"
	alert.subject = "Subject"
	alert.message = "Message"
	alert.document_type = "User"
	alert.event = event
	alert.method = method
	alert.condition = condition
	alert.enabled = 1
	alert.is_standard = 0
	alert.date_changed = "modified"
	alert.days_in_advance = 0
	alert.set_property_after_alert = None
	_remember("SMS Notification", alert)
	return alert


def _date_alert(condition=DELETE_CONDITION):
	alert = date_notification.DateNotification()
	alert.doctype = "Date Notification"
	alert.name = "date-rule"
	alert.doctype_name = "User"
	alert.condition = condition
	alert.enable = 1
	row = types.SimpleNamespace(
		enable=1,
		days=0,
		days_before_or_after="Days After",
		doctype_name="User",
		fieldname="modified",
		is_child_field=0,
		label="Modified",
	)
	alert.date_fields = [row]
	_remember("Date Notification", alert)
	return alert


def _run_as_daily_scheduler(fn):
	# enqueue_events_for_site calls frappe.connect(), which sets Administrator,
	# and execute_job keeps the user captured from that session.
	previous = frappe.session.user
	frappe.set_user("Administrator")
	try:
		return fn()
	finally:
		frappe.set_user(previous)


_install_frappe()
repo_root = str(_HERE.parents[3])
if repo_root not in sys.path:
	sys.path.insert(0, repo_root)

import erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.telegram_notification as telegram_notification
import erpnext_telegram_integration.erpnext_telegram_integration.doctype.sms_notification.sms_notification as sms_notification
import erpnext_telegram_integration.extra_notifications.doctype.date_notification.date_notification as date_notification

VictimDocument._hook_methods = (
	"validate",
	"onload",
	"before_insert",
	"after_insert",
	"before_naming",
	"before_change",
	"before_update_after_submit",
	"before_validate",
	"before_save",
	"autoname",
	"on_update",
	"on_cancel",
	"on_trash",
	"on_submit",
	"on_update_after_submit",
	"on_change",
)


class TestNotificationConditionPrivilegeEscalation(unittest.TestCase):
	def setUp(self):
		_reset_state()
		self.user_name = "user-target@example.com"
		_add_user(self.user_name)

	def test_manager_roles_can_create_telegram_notification_but_not_write_user(self):
		for role in ("Sales Manager", "Accounts Manager", "HR Manager"):
			self.assertTrue(
				_role_allows(role, "Telegram Notification", "create"),
				"{0} cannot create a Telegram Notification".format(role),
			)
			self.assertFalse(_role_allows(role, "User", "write"))
			self.assertFalse(_role_allows(role, "User", "delete"))

	def test_save_rejects_condition_that_calls_db_set(self):
		alert = _telegram_alert()
		with self.assertRaises(Exception):
			alert.validate()
		self.assertEqual(frappe.db.writes, [])
		self.assertEqual(records[("User", self.user_name)]["enabled"], 1)

	def test_save_rejects_condition_that_calls_delete(self):
		alert = _telegram_alert(condition=DELETE_CONDITION)
		with self.assertRaises(Exception):
			alert.validate()
		self.assertEqual(frappe.db.deletes, [])
		self.assertIn(("User", self.user_name), records)

	def test_plain_field_comparison_is_accepted(self):
		alert = _telegram_alert(condition=COMPARISON_CONDITION)
		alert.validate()
		self.assertEqual(frappe.db.writes, [])
		self.assertEqual(frappe.db.deletes, [])

	def test_save_hook_does_not_write_user_field(self):
		_telegram_alert(event="Save")
		user = documents[("User", self.user_name)]
		self._fire(lambda: telegram_notification.run_telegram_notifications(user, "on_update"))
		self.assertEqual(records[("User", self.user_name)]["enabled"], 1)
		self.assertEqual(frappe.db.writes, [])
		self.assertFalse(any(entry[2] == "write" for entry in permission_log))

	def test_submit_cancel_and_new_hooks_do_not_write_user_field(self):
		for method, event in (
			("after_insert", "New"),
			("on_submit", "Submit"),
			("on_cancel", "Cancel"),
		):
			with self.subTest(method=method):
				_reset_state()
				_add_user(self.user_name)
				_telegram_alert(event=event)
				user = documents[("User", self.user_name)]
				self._fire(lambda: telegram_notification.run_telegram_notifications(user, method))
				self.assertEqual(records[("User", self.user_name)]["enabled"], 1)
				self.assertEqual(frappe.db.writes, [])

	def test_open_hook_does_not_write_user_field(self):
		_telegram_alert(event="Method", method="onload")
		user = documents[("User", self.user_name)]
		self._fire(lambda: telegram_notification.run_telegram_notifications(user, "onload"))
		self.assertEqual(records[("User", self.user_name)]["enabled"], 1)
		self.assertEqual(frappe.db.writes, [])

	def test_daily_job_as_administrator_does_not_delete_user(self):
		_telegram_alert(event="Days After", condition=DELETE_CONDITION)
		self._fire(lambda: _run_as_daily_scheduler(telegram_notification.trigger_daily_alerts))
		self.assertIn(("User", self.user_name), records)
		self.assertEqual(frappe.db.deletes, [])

	def test_whitelisted_preview_does_not_write_user_field(self):
		_telegram_alert(event="Days After", condition=WRITE_CONDITION)
		self._fire(lambda: telegram_notification.get_documents_for_today("telegram-rule"))
		self.assertEqual(records[("User", self.user_name)]["enabled"], 1)
		self.assertEqual(frappe.db.writes, [])

	def test_sms_save_rejects_method_condition(self):
		alert = _sms_alert()
		with self.assertRaises(Exception):
			alert.validate()
		self.assertEqual(frappe.db.writes, [])

	def test_sms_save_and_open_hooks_do_not_write_user_field(self):
		for method, event, method_name in (
			("on_update", "Save", None),
			("onload", "Method", "onload"),
		):
			with self.subTest(method=method):
				_reset_state()
				_add_user(self.user_name)
				_sms_alert(event=event, method=method_name)
				user = documents[("User", self.user_name)]
				self._fire(lambda: sms_notification.run_sms_notifications(user, method))
				self.assertEqual(records[("User", self.user_name)]["enabled"], 1)
				self.assertEqual(frappe.db.writes, [])

	def test_sms_daily_job_as_administrator_does_not_delete_user(self):
		_sms_alert(event="Days After", condition=DELETE_CONDITION)
		self._fire(lambda: _run_as_daily_scheduler(sms_notification.trigger_daily_alerts))
		self.assertIn(("User", self.user_name), records)
		self.assertEqual(frappe.db.deletes, [])

	def test_date_notification_save_rejects_method_condition(self):
		alert = _date_alert(condition=DELETE_CONDITION)
		with self.assertRaises(Exception):
			alert.validate()
		self.assertEqual(frappe.db.deletes, [])

	def test_date_notification_daily_job_does_not_delete_user(self):
		_date_alert(condition=DELETE_CONDITION)
		self._fire(lambda: _run_as_daily_scheduler(date_notification.trigger_daily_alerts))
		self.assertIn(("User", self.user_name), records)
		self.assertEqual(frappe.db.deletes, [])

	def test_date_notification_daily_job_does_not_write_user_field(self):
		_date_alert(condition=WRITE_CONDITION)
		self._fire(lambda: _run_as_daily_scheduler(date_notification.trigger_daily_alerts))
		self.assertEqual(records[("User", self.user_name)]["enabled"], 1)
		self.assertEqual(frappe.db.writes, [])

	def _fire(self, fn):
		try:
			fn()
		except Exception:
			return


def _role_allows(role, doctype, ptype):
	for perm in PERMISSIONS.get(doctype, []):
		if perm.get("role") == role and int(perm.get("permlevel") or 0) == 0 and perm.get(ptype):
			return True
	return False


if __name__ == "__main__":
	unittest.main()

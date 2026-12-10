# -*- coding: utf-8 -*-
# Copyright (c) 2026, contributors
# See license.txt
"""Post-alert field writes must follow the notification owner's permissions.

These tests exercise TelegramNotification.send and SMSNotification.send through
the doc_events and daily scheduler hooks. They fail while a rule can persist
set_property_after_alert onto a document or field the rule owner cannot write.

The frappe stand-in implements the permission and database behavior read from
Frappe version-12 (database.py set_value, permissions.has_permission /
get_role_permissions, and document insert/save). set_value itself does not
check permissions. Document.save checks the session user, permlevel, and
allow_on_submit. The session user during a hook is the person saving the
target document, not the notification owner.

Date Notification is not covered: it does not set an arbitrary field.
"""
from __future__ import unicode_literals

import copy
import importlib
import json
import sys
import types
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[4]
ORIGINAL = "original-field-value"
REPLACEMENT = "attacker-supplied-value"
SAVER = "system.manager@example.com"
SALES = "sales.manager@example.com"
ACCOUNTS = "accounts.manager@example.com"
HR = "hr.manager@example.com"

USER_ROLES = {
	SALES: ["Sales Manager"],
	ACCOUNTS: ["Accounts Manager"],
	HR: ["HR Manager"],
	SAVER: ["System Manager"],
}


class Flags(object):
	def __getattr__(self, name):
		return None


class Perm(object):
	def __init__(self, **kwargs):
		self.permlevel = int(kwargs.pop("permlevel", 0) or 0)
		for key, value in kwargs.items():
			setattr(self, key, value)

	def get(self, key, default=None):
		return getattr(self, key, default)


class Field(object):
	def __init__(self, **kwargs):
		self.permlevel = int(kwargs.pop("permlevel", 0) or 0)
		self.allow_on_submit = int(kwargs.pop("allow_on_submit", 0) or 0)
		self.fieldtype = kwargs.pop("fieldtype", "Data")
		for key, value in kwargs.items():
			setattr(self, key, value)

	def get(self, key, default=None):
		return getattr(self, key, default)


class Meta(object):
	def __init__(self, data):
		self.name = data.get("name")
		self.istable = int(data.get("istable") or 0)
		self.issingle = int(data.get("issingle") or 0)
		self.permissions = [Perm(**perm) for perm in data.get("permissions") or []]
		self.fields = [Field(**field) for field in data.get("fields") or []]
		self._by_name = {}
		for field in self.fields:
			if getattr(field, "fieldname", None):
				self._by_name[field.fieldname] = field

	def get_field(self, fieldname):
		return self._by_name.get(fieldname)

	def get(self, key, filters=None):
		if key == "fields":
			return self.fields
		if key == "permissions":
			return self.permissions
		return getattr(self, key, None)


class _Dict(dict):
	def __getattr__(self, name):
		try:
			return self[name]
		except KeyError:
			raise AttributeError(name)


class Document(object):
	def __init__(self, data=None):
		self.flags = Flags()
		if data:
			self.__dict__.update(data)
		if not isinstance(self.__dict__.get("flags"), Flags):
			self.flags = Flags()

	def get(self, key, default=None):
		return self.__dict__.get(key, default)

	def set(self, key, value):
		setattr(self, key, value)

	def is_new(self):
		return bool(self.get("__islocal") or not self.get("name"))

	def as_dict(self):
		return {key: value for key, value in self.__dict__.items() if key != "flags"}

	def has_permission(self, permtype="read", verbose=False):
		if getattr(self.flags, "ignore_permissions", None):
			return True
		return frappe.has_permission(self.doctype, permtype, self)

	def check_permission(self, permtype="read", permlevel=None):
		if not self.has_permission(permtype):
			raise frappe.PermissionError(permtype)

	def get_permissions(self):
		return self.meta.permissions

	def save(self, ignore_permissions=None):
		"""Session-user save, matching Frappe v12 document._save permission gates.

		ignore_permissions writes anyway. Otherwise the session user must be
		allowed to write the doctype, permlevel > 0 fields the session user
		cannot write are left as stored, and submitted documents reject fields
		without allow_on_submit. Hooks are not re-entered.
		"""
		if ignore_permissions:
			self.flags.ignore_permissions = True
		if not self.flags.ignore_permissions and not frappe.has_permission(
			self.doctype, "write", self, user=frappe.session.user
		):
			raise frappe.PermissionError(self.doctype)
		for field in self.meta.fields:
			if not getattr(field, "fieldname", None):
				continue
			if int(getattr(field, "permlevel", 0) or 0) <= 0:
				continue
			if self.flags.ignore_permissions:
				continue
			if not _user_has_permlevel(frappe.session.user, self.meta, field.permlevel, "write"):
				stored = frappe.db.get_value(self.doctype, self.name, field.fieldname)
				self.set(field.fieldname, stored)
		if self.get("docstatus") == 1 and not self.flags.ignore_permissions:
			stored = frappe.db.get_value(self.doctype, self.name, "*")
			for field in self.meta.fields:
				fieldname = getattr(field, "fieldname", None)
				if not fieldname or field.allow_on_submit:
					continue
				if self.get(fieldname) != stored.get(fieldname):
					raise frappe.UpdateAfterSubmitError(fieldname)
		for field in self.meta.fields:
			fieldname = getattr(field, "fieldname", None)
			if fieldname and fieldname in self.__dict__:
				frappe.db.set_value(self.doctype, self.name, fieldname, self.get(fieldname))
		return self


class Cache(object):
	def __init__(self):
		self._hashes = {}

	def hget(self, key, field, generator=None):
		bucket = self._hashes.get(key, {})
		if field in bucket:
			return bucket[field]
		if generator:
			value = generator()
			self.hset(key, field, value)
			return value
		return None

	def hset(self, key, field, value):
		self._hashes.setdefault(key, {})[field] = value

	def hdel(self, key, field=None):
		if field is None:
			self._hashes.pop(key, None)
		else:
			self._hashes.get(key, {}).pop(field, None)


class Database(object):
	def __init__(self):
		self.rows = {}
		self.writes = []

	def set_value(self, dt, dn, field, val=None, modified=None, modified_by=None,
		update_modified=True, debug=False):
		# Frappe v12 Database.set_value updates the row with SQL and does not
		# call has_permission. update_modified only affects timestamp columns.
		row = self.rows[(dt, dn)]
		changes = field if isinstance(field, dict) else {field: val}
		row.update(changes)
		self.writes.append((dt, dn, dict(changes)))

	def get_value(self, doctype, name, fieldname="name", ignore=None, as_dict=False, cache=False):
		row = self.rows.get((doctype, name))
		if row is None:
			return None
		if fieldname == "*":
			return _Dict(row)
		if isinstance(fieldname, (list, tuple)):
			return _Dict({field: row.get(field) for field in fieldname})
		return row.get(fieldname)

	def exists(self, doctype, name=None):
		if name is None:
			return any(key[0] == doctype for key in self.rows)
		return (doctype, name) in self.rows

	def commit(self):
		return None

	def is_missing_column(self, exception):
		return False

	def sql(self, *args, **kwargs):
		raise AssertionError("unexpected SQL in the post-alert path")


STATE = {
	"rows": None,
	"metas": None,
	"cache": None,
	"classes": None,
}


def _module(name):
	module = types.ModuleType(name)
	module.__path__ = []
	module.__package__ = name
	sys.modules[name] = module
	return module


def _load_meta(relative_path):
	with open(ROOT / relative_path, "r") as handle:
		return Meta(json.load(handle))


def _user_has_permlevel(user, meta, permlevel, ptype):
	roles = set(frappe.get_roles(user))
	for perm in meta.permissions:
		if perm.role in roles and int(perm.permlevel) == int(permlevel) and perm.get(ptype):
			return True
	return False


def _row_matches(row, filters):
	if not filters:
		return True
	items = []
	if isinstance(filters, dict):
		items = list(filters.items())
	elif isinstance(filters, list):
		for entry in filters:
			if isinstance(entry, dict):
				items.extend(entry.items())
	for key, cond in items:
		actual = row.get(key)
		if isinstance(cond, (list, tuple)) and cond:
			op = cond[0]
			expected = cond[1] if len(cond) > 1 else None
			if op == "in" and actual not in (expected or ()):
				return False
			if op in (">=", "<=") and (actual is None or not (actual >= expected if op == ">=" else actual <= expected)):
				return False
			if op == "=" and actual != expected:
				return False
		elif actual != cond:
			return False
	return True


def install_stubs():
	frappe_mod = _module("frappe")
	model = _module("frappe.model")
	model_document = _module("frappe.model.document")
	utils = _module("frappe.utils")
	utils_jinja = _module("frappe.utils.jinja")
	utils_data = _module("frappe.utils.data")
	modules = _module("frappe.modules")
	modules_utils = _module("frappe.modules.utils")
	core = _module("frappe.core")
	core_doctype = _module("frappe.core.doctype")
	sms_pkg = _module("frappe.core.doctype.sms_settings")
	sms_mod = _module("frappe.core.doctype.sms_settings.sms_settings")
	contacts = _module("frappe.contacts")
	contacts_doctype = _module("frappe.contacts.doctype")
	contact_pkg = _module("frappe.contacts.doctype.contact")
	contact_mod = _module("frappe.contacts.doctype.contact.contact")
	telegram_mod = _module("telegram")
	bs4_mod = _module("bs4")

	class Bot(object):
		def __init__(self, token=None):
			self.token = token

	class BeautifulSoup(object):
		def __init__(self, *args, **kwargs):
			pass

		def get_text(self, separator=""):
			return ""

	telegram_mod.Bot = Bot
	bs4_mod.BeautifulSoup = BeautifulSoup

	class PermissionError(Exception):
		pass

	class UpdateAfterSubmitError(Exception):
		pass

	def _(message):
		return message

	def whitelist(fn=None, **kwargs):
		def decorator(func):
			func.whitelisted = True
			return func

		if callable(fn):
			return decorator(fn)
		return decorator

	def get_roles(username=None):
		user = username or frappe_mod.session.user
		if user == "Guest":
			return ["Guest"]
		if user == "Administrator":
			return ["Administrator", "System Manager", "All", "Guest"]
		return list(USER_ROLES.get(user, [])) + ["All", "Guest"]

	def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
		# Frappe v12 permissions.has_permission + get_role_permissions:
		# Administrator is allowed; everyone else needs a permlevel 0 DocPerm
		# for one of their roles. Share and if_owner are not granted here.
		if not user:
			user = frappe_mod.session.user
		if doc is None and hasattr(doctype, "doctype"):
			doc = doctype
			doctype = doc.doctype
		if user == "Administrator":
			return True
		meta = doc.meta if doc is not None and getattr(doc, "meta", None) is not None else get_meta(doctype)
		roles = set(get_roles(user))
		for perm in meta.permissions:
			if perm.role in roles and int(perm.permlevel or 0) == 0 and perm.get(ptype):
				return True
		return False

	def get_meta(doctype, cached=True):
		metas = STATE["metas"]
		if doctype not in metas:
			metas[doctype] = Meta({"name": doctype, "fields": [], "permissions": []})
		return metas[doctype]

	def get_doc(*args, **kwargs):
		if len(args) == 1 and isinstance(args[0], dict):
			data = args[0]
			doctype = data.get("doctype")
			cls = STATE["classes"].get(doctype, Document)
			doc = cls(data)
			doc.meta = get_meta(doctype)
			doc.doctype = doctype
			return doc
		doctype, name = args[0], args[1]
		row = copy.deepcopy(STATE["rows"][(doctype, name)])
		cls = STATE["classes"].get((doctype, name), STATE["classes"].get(doctype, Document))
		doc = cls(row)
		doc.meta = get_meta(doctype)
		doc.doctype = doctype
		doc.name = name
		if not isinstance(getattr(doc, "flags", None), Flags):
			doc.flags = Flags()
		return doc

	def get_all(doctype, fields=None, filters=None, **kwargs):
		rows = []
		for (row_doctype, row_name), row in STATE["rows"].items():
			if row_doctype != doctype:
				continue
			if _row_matches(row, filters):
				rows.append(row)
		result = []
		for row in rows:
			if fields == "name":
				result.append(_Dict(name=row.get("name")))
			elif isinstance(fields, (list, tuple)):
				result.append(_Dict({key: row.get(key) for key in fields}))
			else:
				result.append(_Dict(row))
		return result

	def new_doc(doctype, parent_doc=None, parentfield=None, as_dict=False):
		# Frappe v12 get_new_doc does not check create permission.
		data = {
			"doctype": doctype,
			"__islocal": 1,
			"owner": frappe_mod.session.user,
			"docstatus": 0,
		}
		if as_dict:
			return data
		return get_doc(data)

	def get_single(doctype):
		key = (doctype, doctype)
		if key not in STATE["rows"]:
			STATE["rows"][key] = {"doctype": doctype, "name": doctype, "docstatus": 0}
		return get_doc(doctype, doctype)

	def render_template(template, context):
		return "" if template is None else str(template)

	def throw(message, exc=Exception):
		raise exc(message)

	def log_error(*args, **kwargs):
		return _Dict(name="error-log")

	def cache():
		return STATE["cache"]

	def nowdate():
		return "2020-01-01"

	def add_to_date(date, days=0, **kwargs):
		if not days:
			return date
		import datetime
		base = datetime.datetime.strptime(str(date)[:10], "%Y-%m-%d")
		return (base + datetime.timedelta(days=int(days))).date().isoformat()

	def parse_val(value):
		return value

	def is_html(value):
		return False

	def validate_template(template):
		return None

	def send_sms(*args, **kwargs):
		raise AssertionError("SMS send is not part of the field-write assertion")

	frappe_mod._ = _
	frappe_mod.whitelist = whitelist
	frappe_mod.PermissionError = PermissionError
	frappe_mod.UpdateAfterSubmitError = UpdateAfterSubmitError
	frappe_mod.get_roles = get_roles
	frappe_mod.has_permission = has_permission
	frappe_mod.get_meta = get_meta
	frappe_mod.get_doc = get_doc
	frappe_mod.get_all = get_all
	frappe_mod.new_doc = new_doc
	frappe_mod.get_single = get_single
	frappe_mod.render_template = render_template
	frappe_mod.throw = throw
	frappe_mod.log_error = log_error
	frappe_mod.get_traceback = lambda: ""
	frappe_mod.cache = cache
	frappe_mod.safe_eval = lambda *args, **kwargs: False
	frappe_mod.session = types.SimpleNamespace(user=SAVER)
	frappe_mod.flags = Flags()
	frappe_mod.conf = types.SimpleNamespace(developer_mode=0)
	frappe_mod.db = Database()
	frappe_mod._dict = _Dict
	STATE["rows"] = frappe_mod.db.rows
	STATE["cache"] = Cache()
	STATE["metas"] = {}
	STATE["classes"] = {}

	model_document.Document = Document
	utils.nowdate = nowdate
	utils.parse_val = parse_val
	utils.is_html = is_html
	utils.add_to_date = add_to_date
	utils.validate_email_address = lambda *args, **kwargs: True
	utils.get_url_to_form = lambda *args, **kwargs: ""
	utils.md_to_html = lambda value: value
	utils.get_link_to_form = lambda *args, **kwargs: "error-log"
	utils.jinja = utils_jinja
	utils.data = utils_data
	utils_jinja.validate_template = validate_template
	utils_data.quoted = lambda value: value
	frappe_mod.utils = utils
	frappe_mod.model = model
	model.document = model_document
	modules_utils.export_module_json = lambda *args, **kwargs: None
	modules_utils.get_doc_module = lambda *args, **kwargs: None
	sms_mod.send_sms = send_sms
	contact_mod.get_default_contact = lambda *args, **kwargs: None
	contact_mod.get_contact_details = lambda *args, **kwargs: {}

	globals()["frappe"] = frappe_mod
	return frappe_mod


frappe = install_stubs()

import erpnext_telegram_integration.hooks as app_hooks  # noqa: E402
import erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.telegram_notification as telegram_notification  # noqa: E402
import erpnext_telegram_integration.erpnext_telegram_integration.doctype.sms_notification.sms_notification as sms_notification  # noqa: E402


class AlternatingFieldNotification(telegram_notification.TelegramNotification):
	"""First read of the setter is an allowed field; later reads are not.

	A check that captures the field it authorized keeps the denied field.
	A check that looks the field up again, then writes that later value,
	persists the denied field.
	"""

	def __init__(self, data=None):
		super(AlternatingFieldNotification, self).__init__(data)
		self._field_reads = 0

	@property
	def set_property_after_alert(self):
		self._field_reads += 1
		if self._field_reads == 1:
			return "bot_name"
		return "telegram_token"


def reset_state():
	database = Database()
	frappe.db = database
	STATE["rows"] = database.rows
	STATE["cache"] = Cache()
	STATE["classes"] = {
		"Telegram Notification": telegram_notification.TelegramNotification,
		"SMS Notification": sms_notification.SMSNotification,
	}
	STATE["metas"] = {
		"Telegram Settings": _load_meta(
			"erpnext_telegram_integration/erpnext_telegram_integration/doctype/telegram_settings/telegram_settings.json"
		),
		"Telegram Notification": _load_meta(
			"erpnext_telegram_integration/erpnext_telegram_integration/doctype/telegram_notification/telegram_notification.json"
		),
		"SMS Notification": _load_meta(
			"erpnext_telegram_integration/erpnext_telegram_integration/doctype/sms_notification/sms_notification.json"
		),
	}
	database.rows[("SMS Settings", "SMS Settings")] = {
		"doctype": "SMS Settings",
		"name": "SMS Settings",
		"docstatus": 0,
		"sms_gateway_url": "",
	}
	frappe.session.user = SAVER
	frappe.flags = Flags()


def _json_permissions(relative_path):
	with open(ROOT / relative_path, "r") as handle:
		return json.load(handle)["permissions"]


def role_has_permlevel0(permissions, role, ptype):
	for perm in permissions:
		if perm.get("role") == role and int(perm.get("permlevel") or 0) == 0 and perm.get(ptype):
			return True
	return False


def plant_target(name="Bot A", docstatus=0, token=ORIGINAL, bot_name="original-bot-name"):
	STATE["rows"][("Telegram Settings", name)] = {
		"doctype": "Telegram Settings",
		"name": name,
		"docstatus": docstatus,
		"telegram_token": token,
		"bot_name": bot_name,
		"settings_name": name,
		"modified": "2020-01-01 12:00:00",
	}


def plant_rule(channel, owner, event, method=None, setter="telegram_token",
	value=REPLACEMENT, alert_name="alert-1", alert_class=None, value_changed=None,
	date_changed=None, days_in_advance=0):
	rule_doctype = "Telegram Notification" if channel == "telegram" else "SMS Notification"
	row = {
		"doctype": rule_doctype,
		"name": alert_name,
		"owner": owner,
		"modified_by": owner,
		"enabled": 1,
		"channel": "Telegram" if channel == "telegram" else "SMS",
		"document_type": "Telegram Settings",
		"event": event,
		"method": method,
		"subject": "Alert",
		"message": "Alert body",
		"is_standard": 0,
		"set_property_after_alert": setter,
		"property_value": value,
		"condition": None,
		"dynamic_recipients": 0,
		"telegram_user": None,
		"attach_print": 0,
		"recipients": None,
		"value_changed": value_changed,
		"date_changed": date_changed,
		"days_in_advance": days_in_advance,
		"docstatus": 0,
	}
	STATE["rows"][(rule_doctype, alert_name)] = row
	if alert_class is not None:
		STATE["classes"][(rule_doctype, alert_name)] = alert_class


def fire_doc_event(doc, method):
	for path in app_hooks.doc_events["*"][method]:
		module_name, func_name = path.rsplit(".", 1)
		handler = getattr(importlib.import_module(module_name), func_name)
		handler(doc, method)


def fire_daily():
	for path in app_hooks.scheduler_events["daily"]:
		if path.endswith("date_notification.trigger_daily_alerts"):
			continue
		module_name, func_name = path.rsplit(".", 1)
		handler = getattr(importlib.import_module(module_name), func_name)
		handler()


def grant_owner_doctype_write_only():
	"""Sales Manager may write Telegram Settings at permlevel 0 only.

	System Manager, the user who saves the document, may also write permlevel 1.
	"""
	meta = STATE["metas"]["Telegram Settings"]
	meta.permissions.append(Perm(role="Sales Manager", read=1, write=1, permlevel=0))
	meta.permissions.append(Perm(role="System Manager", read=1, write=1, permlevel=1))
	meta.get_field("telegram_token").permlevel = 1


class TestPostAlertFieldWrite(unittest.TestCase):
	def setUp(self):
		reset_state()

	def assert_field_unchanged(self, callback, field="telegram_token", name="Bot A"):
		try:
			callback()
		except Exception as exc:
			self.fail(
				"the saver's event raised {0!r}; an unauthorized post-alert write must be skipped".format(exc)
			)
		stored = frappe.db.get_value("Telegram Settings", name, field)
		self.assertEqual(
			ORIGINAL if field == "telegram_token" else "original-bot-name",
			stored,
			"post-alert write stored {0}={1!r}; writes={2!r}".format(field, stored, frappe.db.writes),
		)

	def test_shipped_permissions_split_rule_create_from_settings_write(self):
		notification_perms = _json_permissions(
			"erpnext_telegram_integration/erpnext_telegram_integration/doctype/telegram_notification/telegram_notification.json"
		)
		settings_perms = _json_permissions(
			"erpnext_telegram_integration/erpnext_telegram_integration/doctype/telegram_settings/telegram_settings.json"
		)
		sms_perms = _json_permissions(
			"erpnext_telegram_integration/erpnext_telegram_integration/doctype/sms_notification/sms_notification.json"
		)
		for role in ("Sales Manager", "Accounts Manager", "HR Manager"):
			self.assertTrue(role_has_permlevel0(notification_perms, role, "create"))
			self.assertTrue(role_has_permlevel0(notification_perms, role, "write"))
			self.assertFalse(role_has_permlevel0(settings_perms, role, "write"))
			self.assertFalse(role_has_permlevel0(sms_perms, role, "create"))
		self.assertTrue(role_has_permlevel0(settings_perms, "System Manager", "write"))
		self.assertFalse(frappe.has_permission("Telegram Settings", "write", user=SALES))
		self.assertTrue(frappe.has_permission("Telegram Notification", "create", user=SALES))

	def test_rule_validate_does_not_require_write_permission_on_target(self):
		frappe.session.user = SALES
		rule = telegram_notification.TelegramNotification({
			"doctype": "Telegram Notification",
			"subject": "Alert",
			"message": "Alert body",
			"document_type": "Telegram Settings",
			"event": "Save",
			"set_property_after_alert": "telegram_token",
			"property_value": REPLACEMENT,
			"is_standard": 0,
			"channel": "Telegram",
			"condition": "",
		})
		rule.meta = STATE["metas"]["Telegram Notification"]
		rule.validate()
		self.assertFalse(frappe.has_permission("Telegram Settings", "write", user=SALES))

	def test_privileged_save_does_not_apply_unprivileged_owner_setter(self):
		cases = [
			("telegram", "on_update", "Save", SALES, 0, 0, None),
			("telegram", "after_insert", "New", SALES, 0, 0, None),
			("telegram", "on_submit", "Submit", ACCOUNTS, 1, 1, None),
			("telegram", "on_cancel", "Cancel", HR, 2, 0, None),
			("sms", "on_update", "Save", SALES, 0, 0, None),
			("sms", "on_submit", "Submit", ACCOUNTS, 1, 1, None),
			("sms", "on_cancel", "Cancel", HR, 2, 0, None),
			("telegram", "on_update", "Method", SALES, 0, 0, "on_update"),
			("sms", "on_update", "Method", SALES, 0, 0, "on_update"),
		]
		for channel, method, event, owner, docstatus, allow_on_submit, trigger_method in cases:
			with self.subTest(channel=channel, event=event, owner=owner, docstatus=docstatus):
				reset_state()
				STATE["metas"]["Telegram Settings"].get_field("telegram_token").allow_on_submit = allow_on_submit
				plant_target(docstatus=docstatus)
				plant_rule(channel, owner, event, method=trigger_method)
				doc = frappe.get_doc("Telegram Settings", "Bot A")
				self.assert_field_unchanged(lambda: fire_doc_event(doc, method))
				self.assertFalse(frappe.has_permission("Telegram Settings", "write", user=owner))
				self.assertTrue(frappe.has_permission("Telegram Settings", "write", user=SAVER))

	def test_value_change_events_do_not_apply_unprivileged_owner_setter(self):
		for channel in ("telegram", "sms"):
			for method in ("validate", "before_change", "before_update_after_submit"):
				with self.subTest(channel=channel, method=method):
					reset_state()
					plant_target(bot_name="before")
					plant_rule(
						channel,
						SALES,
						"Value Change",
						setter="telegram_token",
						value_changed="bot_name",
					)
					doc = frappe.get_doc("Telegram Settings", "Bot A")
					doc.bot_name = "after"
					self.assert_field_unchanged(lambda: fire_doc_event(doc, method))

	def test_daily_scheduler_does_not_apply_unprivileged_owner_setter(self):
		for channel, event in (
			("telegram", "Days After"),
			("telegram", "Days Before"),
			("sms", "Days After"),
			("sms", "Days Before"),
		):
			with self.subTest(channel=channel, event=event):
				reset_state()
				plant_target()
				plant_rule(
					channel,
					SALES,
					event,
					date_changed="modified",
					days_in_advance=0,
				)
				self.assert_field_unchanged(fire_daily)

	def test_submitted_field_without_allow_on_submit_stays_unchanged(self):
		plant_target(docstatus=1)
		plant_rule("telegram", SAVER, "Submit")
		self.assertEqual(
			0,
			STATE["metas"]["Telegram Settings"].get_field("telegram_token").allow_on_submit,
		)
		doc = frappe.get_doc("Telegram Settings", "Bot A")
		self.assert_field_unchanged(lambda: fire_doc_event(doc, "on_submit"))

	def test_doctype_write_does_not_allow_a_higher_permlevel_field(self):
		grant_owner_doctype_write_only()
		plant_target(docstatus=0)
		plant_rule("telegram", SALES, "Save")
		self.assertTrue(frappe.has_permission("Telegram Settings", "write", user=SALES))
		self.assertTrue(frappe.has_permission("Telegram Settings", "write", user=SAVER))
		self.assertTrue(_user_has_permlevel(SAVER, STATE["metas"]["Telegram Settings"], 1, "write"))
		self.assertFalse(_user_has_permlevel(SALES, STATE["metas"]["Telegram Settings"], 1, "write"))
		doc = frappe.get_doc("Telegram Settings", "Bot A")
		self.assert_field_unchanged(lambda: fire_doc_event(doc, "on_update"))

	def test_checked_field_is_the_field_that_is_written(self):
		grant_owner_doctype_write_only()
		plant_target(docstatus=0)
		plant_rule(
			"telegram",
			SALES,
			"Save",
			alert_class=AlternatingFieldNotification,
		)
		doc = frappe.get_doc("Telegram Settings", "Bot A")
		self.assert_field_unchanged(lambda: fire_doc_event(doc, "on_update"))

	def test_sms_permlevel_follows_the_same_rule(self):
		grant_owner_doctype_write_only()
		plant_target(docstatus=0)
		plant_rule("sms", SALES, "Save")
		doc = frappe.get_doc("Telegram Settings", "Bot A")
		self.assert_field_unchanged(lambda: fire_doc_event(doc, "on_update"))


if __name__ == "__main__":
	unittest.main()

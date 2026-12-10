# -*- coding: utf-8 -*-
# Security tests for unowned Telegram User Settings party bindings.
#
# These tests fail while the vulnerability is present and pass once a fix
# refuses the binding and stops one failed send from aborting later alerts.
#
# Run:
#   python -m unittest erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.test_unowned_party_binding
#
# Framework behavior that is not implemented in this repository is executed
# from the Frappe v12 sources in frappe_v12_reference/ (permissions.py and
# naming.py from frappe commit 9eeb48ea73bcf623f887919f140b11302ee79986,
# branch version-12). Query execution, document insert order, and the
# Telegram HTTP call are driven here and follow those sources.

from __future__ import unicode_literals

import importlib.util
import json
import os
import sys
import types
import unittest
from datetime import datetime


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
REFERENCE_DIR = os.path.join(os.path.dirname(__file__), "frappe_v12_reference")
USER_SETTINGS_JSON = os.path.join(
	REPO_ROOT,
	"erpnext_telegram_integration",
	"erpnext_telegram_integration",
	"doctype",
	"telegram_user_settings",
	"telegram_user_settings.json",
)
PARTY_TYPES = ("Customer", "Supplier", "Student", "Employee")
ATTACKER = "attacker@example.com"
MANAGER = "office-manager@example.com"
SALES_USER = "sales@example.com"
# Obvious placeholder. python-telegram-bot 13.15 Bot._validate_token accepts
# this shape and rejects a missing token. It is not a credential.
BOT_TOKEN = "100000:placeholder-token"
VICTIM_CHAT = "victim-chat"
ATTACKER_CHAT = "attacker-chat"
GOOD_CHAT = "good-chat"
UNREACHABLE_CHAT = "unreachable-chat"


def _load_reference(module_name, filename):
	path = os.path.join(REFERENCE_DIR, filename)
	spec = importlib.util.spec_from_file_location(module_name, path)
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _cint(value, default=0):
	# frappe/utils/data.py cint, v12.
	try:
		return int(float(value))
	except Exception:
		return default


def _now_datetime():
	return datetime.utcnow().replace(tzinfo=None)


def _nowdate():
	return _now_datetime().strftime("%Y-%m-%d")


def _add_to_date(date, years=0, months=0, weeks=0, days=0, hours=0, minutes=0, seconds=0, as_string=False, as_datetime=False):
	# frappe/utils/data.py add_to_date, v12. now_datetime() above stands in
	# for convert_utc_to_user_timezone, which is a no-op in UTC.
	from dateutil.relativedelta import relativedelta
	from dateutil import parser
	import six

	if date is None:
		date = _now_datetime()
	if hours:
		as_datetime = True
	if isinstance(date, six.string_types):
		as_string = True
		if " " in date:
			as_datetime = True
		date = parser.parse(date)
	date = date + relativedelta(years=years, months=months, weeks=weeks, days=days, hours=hours, minutes=minutes, seconds=seconds)
	if as_string:
		if as_datetime:
			return date.strftime("%Y-%m-%d %H:%M:%S.%f")
		return date.strftime("%Y-%m-%d")
	return date


def _render_template(template, context, is_path=None, safe_render=True):
	# frappe/utils/jinja.py render_template string branch, v12.
	from jinja2 import TemplateError
	from jinja2.sandbox import SandboxedEnvironment
	import frappe

	if not template:
		return ""
	if safe_render and ".__" in template:
		frappe.throw("Illegal template")
	try:
		return SandboxedEnvironment().from_string(template).render(context)
	except TemplateError:
		frappe.throw("Jinja Template Error")


def _get_user_permissions(user=None):
	# frappe/core/doctype/user_permission/user_permission.py get_user_permissions, v12.
	# No User Permission rows are configured, which is the default.
	import frappe

	if frappe.request and frappe.local.form_dict.cmd == "get_user_permissions":
		user = frappe.session.user
	if not user:
		user = frappe.session.user
	if not user or user == "Administrator":
		return {}
	cached_user_permissions = frappe.cache().hget("user_permissions", user)
	if cached_user_permissions is not None:
		return cached_user_permissions
	out = {}

	def add_doc_to_perm(perm, doc_name, is_default):
		if not out.get(perm.allow):
			out[perm.allow] = []
		out[perm.allow].append(frappe._dict({
			"doc": doc_name,
			"applicable_for": perm.get("applicable_for"),
			"is_default": is_default,
		}))

	try:
		for perm in frappe.get_all("User Permission",
			fields=["allow", "for_value", "applicable_for", "is_default"],
			filters=dict(user=user)):
			add_doc_to_perm(perm, perm.for_value, perm.is_default)
		out = frappe._dict(out)
		frappe.cache().hset("user_permissions", user, out)
	except frappe.db.SQLError:
		pass
	return out


class _dict(dict):
	def __getattr__(self, name):
		try:
			return self[name]
		except KeyError:
			raise AttributeError(name)

	def __setattr__(self, name, value):
		self[name] = value


class Flags(object):
	def __init__(self):
		object.__setattr__(self, "_values", {})

	def __getattr__(self, name):
		return self._values.get(name)

	def __setattr__(self, name, value):
		self._values[name] = value

	def get(self, name, default=None):
		return self._values.get(name, default)

	def __getitem__(self, name):
		return self._values[name]

	def __setitem__(self, name, value):
		self._values[name] = value

	def pop(self, name, default=None):
		return self._values.pop(name, default)


class Field(dict):
	def __getattr__(self, name):
		if name in self:
			return self[name]
		if name.startswith("_"):
			raise AttributeError(name)
		return None


class Meta(object):
	def __init__(self, data):
		self.name = data.get("name")
		self.autoname = data.get("autoname") or ""
		self.istable = 0
		self.issingle = 0
		self.is_submittable = data.get("is_submittable") or 0
		self.allow_import = data.get("allow_import") or 0
		self.permissions = [Field(row) for row in data.get("permissions") or []]
		self.fields = [Field(row) for row in data.get("fields") or []]
		self.sort_field = data.get("sort_field") or "modified"
		self.sort_order = data.get("sort_order") or "DESC"

	def get_link_fields(self):
		# frappe/model/meta.py get_link_fields, v12.
		return self.get("fields", {"fieldtype": "Link", "options": ["!=", "[Select]"]})

	def get_field(self, fieldname):
		for field in self.fields:
			if field.get("fieldname") == fieldname:
				return field
		return None

	def get(self, key, filters=None):
		if key == "fields":
			rows = list(self.fields)
			for fieldname, expected in (filters or {}).items():
				if isinstance(expected, (list, tuple)) and expected and expected[0] in ("=", "!="):
					operator, value = expected[0], expected[1]
					if operator == "=":
						rows = [row for row in rows if row.get(fieldname) == value]
					else:
						rows = [row for row in rows if row.get(fieldname) != value]
				else:
					rows = [row for row in rows if row.get(fieldname) == expected]
			return rows
		if key == "issingle":
			return self.issingle
		if key == "permissions":
			return self.permissions
		return None

	def get_high_permlevel_fields(self):
		return []


class Cache(object):
	def __init__(self):
		self.store = {}

	def hget(self, key, field, generator=None):
		bucket = self.store.setdefault(key, {})
		if field in bucket:
			return bucket[field]
		if generator is None:
			return None
		value = generator()
		bucket[field] = value
		return value

	def hset(self, key, field, value):
		self.store.setdefault(key, {})[field] = value

	def hdel(self, key, field=None):
		if field is None:
			self.store.pop(key, None)
		else:
			self.store.get(key, {}).pop(field, None)


class MemoryDB(object):
	def __init__(self, store):
		self.store = store
		self.commits = 0
		self.value_cache = {}
		self.SQLError = type("SQLError", (Exception,), {})

	def sql(self, query, values=None, *args, **kwargs):
		if "tabHas Role" in query:
			user = values[0]
			return [(role,) for role in self.store.user_roles.get(user, [])]
		if "tabRole" in query:
			return [("System Manager",), ("All",), ("Sales User",), ("Guest",)]
		return []

	def get_value(self, doctype, filters=None, fieldname="name", ignore=None, as_dict=False, debug=False, order_by=None, cache=False):
		# frappe/database/database.py get_value: a missing row, and a NULL
		# filters argument (Single lookup), returns None when tabSingles is empty.
		if filters is None or filters == doctype:
			return None
		rows = self.store.rows(doctype)
		if isinstance(filters, str):
			rows = [row for row in rows if row.get("name") == filters]
		elif isinstance(filters, dict):
			rows = [row for row in rows if all(row.get(key) == value for key, value in filters.items())]
		else:
			return None
		if not rows:
			return None
		row = rows[0]
		if isinstance(fieldname, str):
			return row.get(fieldname)
		return [row.get(field) for field in fieldname]

	def commit(self):
		self.commits += 1

	def is_table_missing(self, exception):
		return False

	def is_missing_column(self, exception):
		return False

	def escape(self, value, percent=False):
		return "'" + str(value).replace("'", "''") + "'"


class Store(object):
	def __init__(self):
		self.docs = []
		self.user_roles = {}
		self.queries = []

	def clear(self):
		self.docs = []
		self.queries = []

	def add(self, data):
		row = dict(data)
		self.docs.append(row)
		return row

	def rows(self, doctype):
		return [row for row in self.docs if row.get("doctype") == doctype]

	def names(self, doctype):
		return [row.get("name") for row in self.rows(doctype)]


class Document(object):
	def __init__(self, data=None):
		self.flags = Flags()
		if data:
			for key, value in dict(data).items():
				setattr(self, key, value)

	def get(self, key, default=None):
		return getattr(self, key, default)

	def set(self, key, value):
		setattr(self, key, value)

	def is_new(self):
		return bool(getattr(self, "__islocal", False))

	def get_all_children(self):
		return []

	def run_method(self, method, *args, **kwargs):
		method_object = getattr(self, method, None)
		if callable(method_object):
			return method_object(*args, **kwargs)
		return None

	def insert(self, ignore_permissions=None):
		import frappe
		if ignore_permissions:
			self.flags.ignore_permissions = True
		row = {}
		for key, value in self.__dict__.items():
			if key != "flags":
				row[key] = value
		if not row.get("name"):
			row["name"] = "LOG-{0}".format(len(frappe.local.store.docs) + 1)
		frappe.local.store.add(row)
		self.name = row["name"]
		return self


class Session(object):
	def __init__(self):
		self.user = "Guest"


class Local(object):
	def __init__(self):
		self.role_permissions = {}
		self.form_dict = _dict()
		self.store = Store()


class InvalidToken(Exception):
	pass


class TelegramError(Exception):
	pass


class RecordingBot(object):
	"""Token check is Bot._validate_token from python-telegram-bot 13.15.

	send_message records the payload that Bot._post would send. The unreachable
	chat raises TelegramError, which is what send_message declares for a failed
	Bot API call. No HTTP request is made.
	"""

	def __init__(self, token, *args, **kwargs):
		self.token = self._validate_token(token)

	@staticmethod
	def _validate_token(token):
		if any(character.isspace() for character in token):
			raise InvalidToken()
		left, separator, _right = token.partition(":")
		if (not separator) or (not left.isdigit()) or (len(left) < 3):
			raise InvalidToken()
		return token

	def send_message(self, chat_id, text, **kwargs):
		import frappe
		frappe.local.sent.append({
			"chat_id": chat_id,
			"text": text,
			"token": self.token,
			"user": frappe.session.user,
		})
		if str(chat_id) == UNREACHABLE_CHAT:
			raise TelegramError("bot cannot send to this chat")
		return {"chat_id": chat_id, "text": text}

	def get_updates(self, limit=100):
		return []


def _install_framework():
	if "frappe" in sys.modules and getattr(sys.modules["frappe"], "_party_binding_harness", False):
		return sys.modules["frappe"]

	frappe_mod = types.ModuleType("frappe")
	frappe_mod.__path__ = []
	frappe_mod.__package__ = "frappe"
	frappe_mod._party_binding_harness = True
	frappe_mod._dict = _dict
	frappe_mod.flags = Flags()
	frappe_mod.session = Session()
	frappe_mod.local = Local()
	frappe_mod.request = None
	cache_obj = Cache()
	frappe_mod.local.cache_obj = cache_obj
	# frappe.cache() returns the cache. Call sites use frappe.cache().hget.
	frappe_mod.cache = lambda: cache_obj
	frappe_mod._ = lambda text, *args, **kwargs: text
	frappe_mod.bold = lambda text: text
	frappe_mod.whitelist = lambda *args, **kwargs: (args[0] if args and callable(args[0]) else (lambda fn: fn))
	frappe_mod.ValidationError = type("ValidationError", (Exception,), {})

	def _throw(msg, exc=None, title=None, is_minimizable=None):
		raise (exc or frappe_mod.ValidationError)(msg)

	frappe_mod.throw = _throw
	frappe_mod.PermissionError = type("PermissionError", (Exception,), {})
	frappe_mod.LinkValidationError = type("LinkValidationError", (frappe_mod.ValidationError,), {})
	frappe_mod.DuplicateEntryError = type("DuplicateEntryError", (Exception,), {})
	frappe_mod.NameError = type("NameError", (Exception,), {})
	frappe_mod.DoesNotExistError = type("DoesNotExistError", (Exception,), {})
	frappe_mod.msgprint = lambda *args, **kwargs: None
	frappe_mod.render_template = _render_template
	frappe_mod.log_error = lambda *args, **kwargs: _dict(name="error-log")
	frappe_mod.get_traceback = lambda: "traceback"
	frappe_mod.safe_eval = lambda *args, **kwargs: True
	frappe_mod.is_table = lambda doctype: False
	frappe_mod.get_hooks = lambda hook=None, default=None, app_name=None: {} if hook else {}

	utils_mod = types.ModuleType("frappe.utils")
	utils_mod.__path__ = []
	utils_mod.cint = _cint
	utils_mod.cstr = lambda value, encoding="utf-8": "" if value is None else str(value)
	utils_mod.now_datetime = _now_datetime
	utils_mod.nowdate = _nowdate
	utils_mod.add_to_date = _add_to_date
	utils_mod.get_url_to_form = lambda doctype, name: "desk#Form/{0}/{1}".format(doctype, name)
	utils_mod.get_link_to_form = lambda doctype, name: name
	utils_mod.validate_email_address = lambda value: value
	utils_mod.parse_val = lambda value: value
	utils_mod.is_html = lambda value: False
	utils_mod.md_to_html = lambda value: value
	data_mod = types.ModuleType("frappe.utils.data")
	data_mod.quoted = lambda url: str(url)
	jinja_mod = types.ModuleType("frappe.utils.jinja")
	jinja_mod.validate_template = lambda *args, **kwargs: None
	modules_mod = types.ModuleType("frappe.modules")
	modules_mod.__path__ = []
	modules_utils = types.ModuleType("frappe.modules.utils")
	modules_utils.export_module_json = lambda *args, **kwargs: None
	modules_utils.get_doc_module = lambda *args, **kwargs: None
	share_mod = types.ModuleType("frappe.share")
	share_mod.get_shared = lambda *args, **kwargs: []
	model_mod = types.ModuleType("frappe.model")
	model_mod.__path__ = []
	document_mod = types.ModuleType("frappe.model.document")
	document_mod.Document = Document
	user_perm_pkg = types.ModuleType("frappe.core")
	user_perm_pkg.__path__ = []
	doctype_pkg = types.ModuleType("frappe.core.doctype")
	doctype_pkg.__path__ = []
	user_perm_doctype = types.ModuleType("frappe.core.doctype.user_permission")
	user_perm_doctype.__path__ = []
	user_perm_mod = types.ModuleType("frappe.core.doctype.user_permission.user_permission")
	user_perm_mod.get_user_permissions = _get_user_permissions

	sys.modules["frappe"] = frappe_mod
	sys.modules["frappe.utils"] = utils_mod
	sys.modules["frappe.utils.data"] = data_mod
	sys.modules["frappe.utils.jinja"] = jinja_mod
	sys.modules["frappe.modules"] = modules_mod
	sys.modules["frappe.modules.utils"] = modules_utils
	sys.modules["frappe.share"] = share_mod
	sys.modules["frappe.model"] = model_mod
	sys.modules["frappe.model.document"] = document_mod
	sys.modules["frappe.core"] = user_perm_pkg
	sys.modules["frappe.core.doctype"] = doctype_pkg
	sys.modules["frappe.core.doctype.user_permission"] = user_perm_doctype
	sys.modules["frappe.core.doctype.user_permission.user_permission"] = user_perm_mod
	frappe_mod.utils = utils_mod
	frappe_mod.share = share_mod
	frappe_mod.model = model_mod
	frappe_mod.local.db = None

	telegram_mod = types.ModuleType("telegram")
	telegram_mod.Bot = RecordingBot
	telegram_mod.InvalidToken = InvalidToken
	telegram_mod.error = types.SimpleNamespace(InvalidToken=InvalidToken, TelegramError=TelegramError)
	sys.modules["telegram"] = telegram_mod

	permissions = _load_reference("frappe_v12_permissions", "permissions.py")
	naming = _load_reference("frappe_v12_naming", "naming.py")
	frappe_mod.permissions = permissions
	frappe_mod.has_permission = permissions.has_permission
	frappe_mod.get_roles = permissions.get_roles
	frappe_mod._naming = naming

	db = MemoryDB(frappe_mod.local.store)
	frappe_mod.db = db
	frappe_mod.local.db = db
	frappe_mod.get_value = db.get_value

	def set_user(username):
		# frappe/__init__.py set_user clears the role-permission cache.
		frappe_mod.session.user = username
		frappe_mod.local.role_permissions = {}

	frappe_mod.set_user = set_user

	def get_meta(doctype):
		if doctype == "Telegram User Settings":
			with open(USER_SETTINGS_JSON, "r") as handle:
				data = json.load(handle)
			return Meta(data)
		cached = frappe_mod.local.extra_meta.get(doctype)
		if cached:
			return cached
		return Meta({"name": doctype, "fields": [], "permissions": []})

	frappe_mod.get_meta = get_meta
	frappe_mod.local.extra_meta = {}
	frappe_mod.local.sent = []

	def get_list(doctype, *args, **kwargs):
		# frappe.model.db_query.DatabaseQuery.execute + build_conditions.
		# ignore_permissions skips the owner match condition.
		ignore_permissions = kwargs.get("ignore_permissions")
		filters = kwargs.get("filters")
		fields = kwargs.get("fields") or ["name"]
		order_by = kwargs.get("order_by")
		frappe_mod.local.store.queries.append({
			"doctype": doctype,
			"ignore_permissions": ignore_permissions,
			"filters": filters,
			"user": frappe_mod.session.user,
		})
		rows = []
		for row in frappe_mod.local.store.rows(doctype):
			if not _filters_match(row, filters):
				continue
			if not ignore_permissions and not _owner_match(doctype, row, frappe_mod.session.user):
				continue
			rows.append(row)
		if not order_by:
			rows = sorted(rows, key=lambda row: row.get("modified") or "", reverse=True)
		projected = []
		if isinstance(fields, str):
			fields = [fields]
		for row in rows:
			projected.append(_dict({field: row.get(field) for field in fields}))
		return projected

	def get_all(doctype, *args, **kwargs):
		# Exact frappe/__init__.py get_all from v12: permissions are not checked.
		kwargs["ignore_permissions"] = True
		if "limit_page_length" not in kwargs:
			kwargs["limit_page_length"] = 0
		return get_list(doctype, *args, **kwargs)

	frappe_mod.get_list = get_list
	frappe_mod.get_all = get_all

	def get_doc(doctype, name=None):
		if isinstance(doctype, dict):
			data = dict(doctype)
			doctype_name = data.get("doctype")
		else:
			doctype_name = doctype
			matches = [row for row in frappe_mod.local.store.rows(doctype_name) if row.get("name") == name]
			if not matches:
				raise frappe_mod.DoesNotExistError(doctype_name, name)
			data = dict(matches[0])
		cls = frappe_mod.local.controllers.get(doctype_name, Document)
		doc = cls(data)
		doc.doctype = doctype_name
		doc.meta = get_meta(doctype_name)
		doc.flags = Flags()
		return doc

	frappe_mod.get_doc = get_doc
	frappe_mod.new_doc = lambda doctype: get_doc({"doctype": doctype, "name": None})
	frappe_mod.local.controllers = {}
	return frappe_mod


def _filters_match(row, filters):
	if not filters:
		return True
	if isinstance(filters, dict):
		items = [filters]
	else:
		items = list(filters)
	for item in items:
		if not isinstance(item, dict):
			continue
		for key, expected in item.items():
			value = row.get(key)
			if isinstance(expected, (list, tuple)) and expected:
				operator = expected[0]
				operand = expected[1] if len(expected) > 1 else None
				if operator == "in" and value not in operand:
					return False
				if operator == ">=" and not (value is not None and value >= operand):
					return False
				if operator == "<=" and not (value is not None and value <= operand):
					return False
				if operator == "=" and value != operand:
					return False
			elif value != expected:
				return False
	return True


def _owner_match(doctype, row, user):
	# frappe/model/db_query.py build_match_conditions: if_owner read adds
	# owner = session user. Administrator's allow-everything permissions do not.
	import frappe
	if user == "Administrator":
		return True
	meta = frappe.get_meta(doctype)
	role_permissions = frappe.permissions.get_role_permissions(meta, user=user)
	if role_permissions.get("if_owner", {}).get("read"):
		return row.get("owner") == user
	return bool(role_permissions.get("read"))


def _validate_links(doc):
	# frappe/model/base_document.py get_invalid_links + document._validate_links, v12.
	# Link permission is not consulted; only existence is.
	import frappe

	invalid = []
	for df in list(doc.meta.get_link_fields()) + list(doc.meta.get("fields", {"fieldtype": ("=", "Dynamic Link")})):
		docname = doc.get(df.fieldname)
		if not docname:
			continue
		if df.fieldtype == "Link":
			linked_doctype = df.options
		else:
			linked_doctype = doc.get(df.options)
			if not linked_doctype:
				frappe.throw("{0} must be set first".format(df.options))
		found = frappe.db.get_value(linked_doctype, docname, "name", cache=True)
		if not found:
			invalid.append("{0}: {1}".format(df.fieldname, docname))
		else:
			setattr(doc, df.fieldname, found)
	if invalid:
		frappe.throw("Could not find {0}".format(", ".join(invalid)), frappe.LinkValidationError)


def insert_telegram_user_settings(user, payload):
	"""Follow Document.insert order from frappe/model/document.py v12.

	check_permission('create') runs before owner is assigned. set_new_name
	clears a caller-supplied name and applies format autoname. _validate does
	not strip read_only fields on a new document, so telegram_chat_id is kept.
	The row is written only after validate returns.
	"""
	import frappe
	from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_user_settings.telegram_user_settings import TelegramUserSettings

	frappe.set_user(user)
	doc = TelegramUserSettings(dict(payload))
	doc.doctype = "Telegram User Settings"
	doc.flags = Flags()
	doc.meta = frappe.get_meta(doc.doctype)
	doc.__islocal = True
	doc.docstatus = 0
	if not doc.flags.ignore_permissions:
		if not frappe.has_permission(doc.doctype, "create", doc):
			frappe.flags.error_message = "Insufficient Permission for {0}".format(doc.doctype)
			raise frappe.PermissionError("Insufficient Permission for {0}".format(doc.doctype))
	if not getattr(doc, "owner", None):
		doc.owner = frappe.session.user
	doc.modified = _now_datetime().strftime("%Y-%m-%d %H:%M:%S.%f")
	doc.modified_by = frappe.session.user
	_validate_links(doc)
	frappe._naming.set_new_name(doc)
	doc.flags.in_insert = True
	doc.run_method("before_validate")
	doc.run_method("validate")
	doc.run_method("before_save")
	doc.flags.in_insert = False
	if doc.name in frappe.local.store.names(doc.doctype):
		raise frappe.DuplicateEntryError(doc.name)
	row = {}
	for key, value in doc.__dict__.items():
		if key != "flags":
			row[key] = value
	frappe.local.store.add(row)
	return doc


def _seed_link_targets():
	import frappe
	store = frappe.local.store
	for doctype_name in ("Customer", "Supplier", "Student", "Employee", "User", "Contact", "DocType"):
		store.add({"doctype": "DocType", "name": doctype_name})
	store.add({"doctype": "Telegram Settings", "name": "Known Bot", "telegram_token": BOT_TOKEN, "owner": "Administrator"})
	store.add({"doctype": "Telegram Settings", "name": "Company Bot", "telegram_token": BOT_TOKEN, "owner": "Administrator"})
	for party in PARTY_TYPES:
		store.add({"doctype": party, "name": "Victim {0}".format(party), "user_id": "victim@example.com", "owner": "Administrator"})
	store.add({"doctype": "User", "name": "victim@example.com", "owner": "Administrator"})
	store.add({"doctype": "Contact", "name": "Victim Contact", "user": "victim@example.com", "owner": "Administrator"})


def _register_doctype(doctype, link_field, link_options):
	import frappe
	frappe.local.extra_meta[doctype] = Meta({
		"name": doctype,
		"fields": [
			{"fieldname": link_field, "fieldtype": "Link", "options": link_options, "label": link_options},
			{"fieldname": "posting_date", "fieldtype": "Datetime", "label": "Posting Date"},
			{"fieldname": "grand_total", "fieldtype": "Currency", "label": "Grand Total"},
		],
	})


def _today_noon():
	return _nowdate() + " 12:00:00.000000"


def _add_profile(name, party, telegram_user, settings, chat_id, owner, modified):
	import frappe
	frappe.local.store.add({
		"doctype": "Telegram User Settings",
		"name": name,
		"party": party,
		"telegram_user": telegram_user,
		"telegram_settings": settings,
		"telegram_chat_id": chat_id,
		"owner": owner,
		"modified": modified,
	})


def _add_notification(name, document_type, event, modified, subject, message):
	import frappe
	frappe.local.store.add({
		"doctype": "Telegram Notification",
		"name": name,
		"enabled": 1,
		"channel": "Telegram",
		"dynamic_recipients": 1,
		"document_type": document_type,
		"event": event,
		"date_changed": "posting_date",
		"days_in_advance": 0,
		"subject": subject,
		"message": message,
		"modified": modified,
		"attach_print": 0,
		"condition": None,
		"is_standard": 0,
		"telegram_user": None,
		"set_property_after_alert": None,
	})


def _add_business_doc(doctype, name, link_field, link_value, grand_total):
	import frappe
	frappe.local.store.add({
		"doctype": doctype,
		"name": name,
		"posting_date": _today_noon(),
		link_field: link_value,
		"grand_total": grand_total,
		"owner": SALES_USER,
		"modified": _today_noon(),
		"docstatus": 0,
	})


def _messages_for(chat_id):
	import frappe
	return [row for row in frappe.local.sent if row["chat_id"] == chat_id]


class TestUnownedTelegramPartyBinding(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		if REPO_ROOT not in sys.path:
			sys.path.insert(0, REPO_ROOT)
		frappe_mod = _install_framework()
		from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.telegram_notification import (
			TelegramNotification,
		)
		from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_user_settings.telegram_user_settings import (
			TelegramUserSettings,
		)
		frappe_mod.local.controllers["Telegram Notification"] = TelegramNotification
		frappe_mod.local.controllers["Telegram User Settings"] = TelegramUserSettings
		cls.frappe = frappe_mod

	def setUp(self):
		frappe = self.frappe
		frappe.local.store.clear()
		frappe.local.store.user_roles = {
			ATTACKER: [],
			MANAGER: ["System Manager"],
			SALES_USER: ["Sales User"],
		}
		frappe.local.sent = []
		frappe.db.commits = 0
		frappe.local.cache_obj.store = {}
		frappe.local.role_permissions = {}
		frappe.local.extra_meta = {}
		frappe.flags = Flags()
		frappe.set_user("Guest")
		_seed_link_targets()

	def test_unprivileged_user_cannot_bind_another_partys_chat(self):
		cases = [
			("Customer", "Victim Customer", "Known Bot"),
			("Supplier", "Victim Supplier", "Known Bot"),
			("Employee", "Victim Employee", "Known Bot"),
			("User", "victim@example.com", "Known Bot"),
			("Contact", "Victim Contact", "Known Bot"),
		]
		for party, telegram_user, settings in cases:
			with self.subTest(party=party):
				self.frappe.local.store.docs = [
					row for row in self.frappe.local.store.docs
					if row.get("doctype") != "Telegram User Settings"
				]
				payload = {
					"doctype": "Telegram User Settings",
					"name": "attacker-supplied-name",
					"party": party,
					"telegram_user": telegram_user,
					"telegram_settings": settings,
					"telegram_chat_id": ATTACKER_CHAT,
				}
				with self.assertRaises((self.frappe.PermissionError, self.frappe.ValidationError)):
					insert_telegram_user_settings(ATTACKER, payload)
				self.assertNotIn(
					"{0}-{1}".format(telegram_user, settings),
					self.frappe.local.store.names("Telegram User Settings"),
				)
				self.assertNotIn("attacker-supplied-name", self.frappe.local.store.names("Telegram User Settings"))
				self.assertFalse(any(row.get("telegram_chat_id") == ATTACKER_CHAT for row in self.frappe.local.store.rows("Telegram User Settings")))

	def test_system_manager_can_store_chat_id_from_the_api(self):
		payload = {
			"doctype": "Telegram User Settings",
			"party": "Customer",
			"telegram_user": "Victim Customer",
			"telegram_settings": "Company Bot",
			"telegram_chat_id": VICTIM_CHAT,
		}
		doc = insert_telegram_user_settings(MANAGER, payload)
		stored = [
			row for row in self.frappe.local.store.rows("Telegram User Settings")
			if row.get("name") == doc.name
		]
		self.assertEqual(stored[0].get("telegram_chat_id"), VICTIM_CHAT)
		self.assertEqual(doc.name, "Victim Customer-Company Bot")

	def test_daily_dynamic_alert_does_not_deliver_victim_document_to_unowned_profile(self):
		from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.telegram_notification import (
			trigger_daily_alerts,
		)

		_register_doctype("Sales Invoice", "customer", "Customer")
		_add_profile(
			"Victim Customer-Company Bot", "Customer", "Victim Customer", "Company Bot",
			VICTIM_CHAT, "Administrator", "2026-01-01 00:00:00.000000",
		)
		_add_profile(
			"Victim Customer-Known Bot", "Customer", "Victim Customer", "Known Bot",
			ATTACKER_CHAT, ATTACKER, "2026-06-01 00:00:00.000000",
		)
		_add_notification(
			"Customer Daily", "Sales Invoice", "Days Before", "2026-12-01 00:00:00.000000",
			"{{ doc.name }}", "Amount {{ doc.grand_total }}",
		)
		_add_business_doc("Sales Invoice", "SINV-0001", "customer", "Victim Customer", 1840)

		# Scheduler connect() sets Administrator before the daily hook runs.
		self.frappe.set_user("Administrator")
		trigger_daily_alerts()

		dynamic_queries = [
			query for query in self.frappe.local.store.queries
			if query["doctype"] == "Telegram User Settings"
		]
		self.assertTrue(dynamic_queries)
		self.assertTrue(all(query["ignore_permissions"] for query in dynamic_queries))
		self.assertTrue(all(query["user"] == "Administrator" for query in self.frappe.local.sent))

		victim_messages = _messages_for(VICTIM_CHAT)
		self.assertTrue(victim_messages)
		self.assertIn("SINV-0001", victim_messages[0]["text"])
		self.assertIn("1840", victim_messages[0]["text"])
		self.assertFalse(_messages_for(ATTACKER_CHAT))
		self.assertGreaterEqual(self.frappe.db.commits, 1)

	def test_document_event_dynamic_alert_skips_unowned_profile(self):
		from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.telegram_notification import (
			run_telegram_notifications,
		)

		_register_doctype("Sales Invoice", "customer", "Customer")
		_add_profile(
			"Victim Customer-Company Bot", "Customer", "Victim Customer", "Company Bot",
			VICTIM_CHAT, "Administrator", "2026-01-01 00:00:00.000000",
		)
		_add_profile(
			"Victim Customer-Known Bot", "Customer", "Victim Customer", "Known Bot",
			ATTACKER_CHAT, ATTACKER, "2026-06-01 00:00:00.000000",
		)
		_add_notification(
			"Customer Submit", "Sales Invoice", "Submit", "2026-12-01 00:00:00.000000",
			"{{ doc.name }}", "Amount {{ doc.grand_total }}",
		)
		_add_business_doc("Sales Invoice", "SINV-0002", "customer", "Victim Customer", 275)
		doc = self.frappe.get_doc("Sales Invoice", "SINV-0002")
		self.frappe.set_user(SALES_USER)
		run_telegram_notifications(doc, "on_submit")

		victim_messages = _messages_for(VICTIM_CHAT)
		self.assertTrue(victim_messages)
		self.assertIn("SINV-0002", victim_messages[0]["text"])
		self.assertIn("275", victim_messages[0]["text"])
		self.assertEqual(victim_messages[0]["user"], SALES_USER)
		self.assertFalse(_messages_for(ATTACKER_CHAT))

	def test_dynamic_send_skips_unowned_profiles_for_every_party_link(self):
		from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.telegram_notification import (
			TelegramNotification,
		)

		for party in PARTY_TYPES:
			with self.subTest(party=party):
				self.frappe.local.sent = []
				doctype = "Party Doc {0}".format(party)
				link_field = "party_link"
				_register_doctype(doctype, link_field, party)
				victim = "Victim {0}".format(party)
				_add_profile(
					"{0}-Company Bot".format(victim), party, victim, "Company Bot",
					"admin-{0}-chat".format(party), "Administrator", "2026-01-01 00:00:00.000000",
				)
				_add_profile(
					"{0}-Known Bot".format(victim), party, victim, "Known Bot",
					"attacker-{0}-chat".format(party), ATTACKER, "2026-06-01 00:00:00.000000",
				)
				_add_business_doc(doctype, "DOC-{0}".format(party), link_field, victim, 90)
				notification = TelegramNotification({
					"doctype": "Telegram Notification",
					"name": "Dynamic {0}".format(party),
					"channel": "Telegram",
					"dynamic_recipients": 1,
					"document_type": doctype,
					"subject": "{{ doc.name }}",
					"message": "Amount {{ doc.grand_total }}",
					"attach_print": 0,
					"telegram_user": None,
					"set_property_after_alert": None,
					"is_standard": 0,
				})
				notification.meta = self.frappe.get_meta("Telegram Notification")
				doc = self.frappe.get_doc(doctype, "DOC-{0}".format(party))
				self.frappe.set_user(SALES_USER)
				notification.send(doc)
				admin_messages = _messages_for("admin-{0}-chat".format(party))
				self.assertTrue(admin_messages)
				self.assertIn("DOC-{0}".format(party), admin_messages[0]["text"])
				self.assertIn("90", admin_messages[0]["text"])
				self.assertFalse(_messages_for("attacker-{0}-chat".format(party)))

	def test_failed_daily_send_does_not_abort_later_alerts(self):
		from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.telegram_notification import (
			trigger_daily_alerts,
		)

		_register_doctype("Broken Doc", "customer", "Customer")
		_register_doctype("Good Doc", "customer", "Customer")
		self.frappe.local.store.add({"doctype": "Customer", "name": "Broken Customer", "owner": "Administrator"})
		self.frappe.local.store.add({"doctype": "Customer", "name": "Good Customer", "owner": "Administrator"})
		_add_profile(
			"Broken Customer-empty", "Customer", "Broken Customer", None,
			UNREACHABLE_CHAT, "Administrator", "2026-06-01 00:00:00.000000",
		)
		_add_profile(
			"Good Customer-Company Bot", "Customer", "Good Customer", "Company Bot",
			GOOD_CHAT, "Administrator", "2026-01-01 00:00:00.000000",
		)
		_add_notification(
			"AAA Broken", "Broken Doc", "Days Before", "2026-12-10 23:00:00.000000",
			"{{ doc.name }}", "Amount {{ doc.grand_total }}",
		)
		_add_notification(
			"ZZZ Good", "Good Doc", "Days Before", "2026-01-01 00:00:00.000000",
			"{{ doc.name }}", "Amount {{ doc.grand_total }}",
		)
		_add_business_doc("Broken Doc", "BROKEN-1", "customer", "Broken Customer", 10)
		_add_business_doc("Good Doc", "GOOD-1", "customer", "Good Customer", 2500)

		self.frappe.set_user("Administrator")
		try:
			trigger_daily_alerts()
		except Exception as exc:
			self.fail("daily alert run aborted on the unsendsable profile: {0}".format(exc))

		good_messages = _messages_for(GOOD_CHAT)
		self.assertTrue(good_messages)
		self.assertIn("GOOD-1", good_messages[0]["text"])
		self.assertIn("2500", good_messages[0]["text"])
		self.assertGreaterEqual(self.frappe.db.commits, 1)

	def test_failed_recipient_does_not_skip_later_recipients_on_document_event(self):
		from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.telegram_notification import (
			run_telegram_notifications,
		)

		_register_doctype("Sales Invoice", "customer", "Customer")
		_add_profile(
			"Victim Customer-Broken Bot", "Customer", "Victim Customer", "Known Bot",
			UNREACHABLE_CHAT, "Administrator", "2026-06-01 00:00:00.000000",
		)
		_add_profile(
			"Victim Customer-Company Bot", "Customer", "Victim Customer", "Company Bot",
			VICTIM_CHAT, "Administrator", "2026-01-01 00:00:00.000000",
		)
		_add_notification(
			"Submit Alert", "Sales Invoice", "Submit", "2026-12-01 00:00:00.000000",
			"{{ doc.name }}", "Amount {{ doc.grand_total }}",
		)
		_add_business_doc("Sales Invoice", "SINV-0003", "customer", "Victim Customer", 64)
		doc = self.frappe.get_doc("Sales Invoice", "SINV-0003")
		self.frappe.set_user(SALES_USER)
		try:
			run_telegram_notifications(doc, "on_submit")
		except Exception as exc:
			self.fail("document event aborted on the unsendsable profile: {0}".format(exc))

		victim_messages = _messages_for(VICTIM_CHAT)
		self.assertTrue(victim_messages)
		self.assertIn("SINV-0003", victim_messages[0]["text"])
		self.assertIn("64", victim_messages[0]["text"])


if __name__ == "__main__":
	unittest.main()

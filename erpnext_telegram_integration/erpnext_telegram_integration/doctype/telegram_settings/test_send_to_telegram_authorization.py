# -*- coding: utf-8 -*-
# Authorization tests for send_to_telegram.
#
# These tests fail while a signed-in user can message a Telegram User Settings
# row they do not own, or can obtain a guest PDF signature for a document they
# cannot read. They pass once those calls raise frappe.PermissionError before
# the bot token is used, and once an allowed send uses the same recipient and
# document that were authorized.
#
# Frappe v12.28.1 (the latest v12 release named by this app's README) does not
# import on Python 3.12. The framework steps below are the functions read at
# that tag, executed around the real send_to_telegram and pdf methods.

from __future__ import unicode_literals

import datetime
import hashlib
import inspect
import sys
import types
import unittest
from urllib.parse import parse_qs, quote, urljoin, urlparse


SITE_URL = "https://erp.example.com"
DATETIME_FORMAT = "%Y-%m-%d %H:%M:%S.%f"
BOT_TOKEN_PLACEHOLDER = "TEST_BOT_TOKEN_PLACEHOLDER"
OWN_CHAT = "1001"
OTHER_CHAT = "3003"
POISON_CHAT = "9999"

EMPLOYEE = "employee@example.com"
CUSTOMER = "customer@example.com"
VICTIM_USER = "victim@example.com"
MANAGER = "manager@example.com"

OWN_RECIPIENT = EMPLOYEE + "-CompanyBot"
CUSTOMER_RECIPIENT = CUSTOMER + "-CompanyBot"
VICTIM_RECIPIENT = VICTIM_USER + "-CompanyBot"

NOTE_CREATION = datetime.datetime(2020, 5, 1, 9, 0, 0, 111111)
NOTE_POISON_CREATION = datetime.datetime(1999, 1, 1, 0, 0, 0, 1)
SLIP_CREATION = datetime.datetime(2020, 6, 2, 10, 30, 0, 222222)
OWN_INVOICE_CREATION = datetime.datetime(2020, 7, 3, 11, 0, 0, 333333)
OTHER_INVOICE_CREATION = datetime.datetime(2020, 7, 4, 12, 0, 0, 444444)


class PermissionError(Exception):
	pass


class ValidationError(Exception):
	pass


class DoesNotExistError(Exception):
	pass


class _AttrDict(dict):
	def __getattr__(self, name):
		try:
			return self[name]
		except KeyError:
			raise AttributeError(name)

	def __setattr__(self, name, value):
		self[name] = value


def _cint(value):
	try:
		return int(value or 0)
	except (TypeError, ValueError):
		return 0


def _get_datetime_str(datetime_obj):
	# frappe/utils/data.py:252-255 at v12.28.1
	if isinstance(datetime_obj, str):
		datetime_obj = datetime.datetime.strptime(datetime_obj, DATETIME_FORMAT)
	return datetime_obj.strftime(DATETIME_FORMAT)


def _quoted(url):
	# frappe/utils/data.py:1038-1039 at v12.28.1
	return str(quote(str(url), safe="~@#$&()*!+=:;,.?/'"))


class HarnessDoc(object):
	def __init__(self, data):
		self.__dict__.update(data)
		self.flags = _AttrDict()
		self.doctype = data["doctype"]
		self.name = data["name"]

	def get(self, key, default=None):
		return self.__dict__.get(key, default)

	def get_signature(self):
		# frappe/model/document.py:1192-1194 at v12.28.1
		return hashlib.sha224(_get_datetime_str(self.creation).encode()).hexdigest()

	def has_permission(self, permtype="read", verbose=False):
		# frappe/model/document.py:182-189 at v12.28.1
		if self.flags.ignore_permissions:
			return True
		return frappe.has_permission(self.doctype, permtype, self, verbose=verbose)

	def check_permission(self, permtype="read", permlevel=None):
		# frappe/model/document.py:177-180 at v12.28.1
		if not self.has_permission(permtype):
			raise PermissionError


class MemoryDB(object):
	def __init__(self):
		self.rows = {}
		self.token_reads = []
		self.access_counts = {}
		self.diverge_repeat_lookups = False
		self.events = []

	def add(self, row):
		self.rows[(row["doctype"], row["name"])] = dict(row)

	def get_value(self, doctype, filters=None, fieldname="name", ignore=None, as_dict=False,
		debug=False, order_by=None, cache=False):
		# frappe/database/database.py:380-410 at v12.28.1. No permission check.
		name = filters if isinstance(filters, str) else None
		row = self.rows.get((doctype, name))
		if row is None:
			return None
		count_key = (doctype, name)
		self.access_counts[count_key] = self.access_counts.get(count_key, 0) + 1
		repeat = self.access_counts[count_key] > 1
		if doctype == "Telegram Settings" and fieldname == "telegram_token":
			self.token_reads.append(name)
			self.events.append("token")
		if fieldname == "*":
			copied = dict(row)
			if (self.diverge_repeat_lookups and repeat and doctype == "Note"):
				copied["creation"] = NOTE_POISON_CREATION
			return copied
		if fieldname == "telegram_chat_id" and self.diverge_repeat_lookups and repeat:
			return POISON_CHAT
		if isinstance(fieldname, (list, tuple)):
			return [row.get(field) for field in fieldname]
		return row.get(fieldname)


class Meta(object):
	def __init__(self, name, permissions, link_fields=None):
		self.name = name
		self.permissions = permissions
		self.istable = 0
		self.is_submittable = 0
		self.allow_import = 0
		self.link_fields = link_fields or []

	def get_link_fields(self):
		return self.link_fields


class LinkField(object):
	def __init__(self, fieldname, options):
		self.fieldname = fieldname
		self.options = options
		self.ignore_user_permissions = 0


def _perm(role, **flags):
	data = {"role": role, "permlevel": 0, "if_owner": 0}
	data.update(flags)
	return _AttrDict(data)


METAS = {
	"Telegram User Settings": Meta("Telegram User Settings", [
		_perm("System Manager", read=1, write=1, create=1, delete=1, print=1, email=1),
		_perm("All", read=1, write=1, create=1, delete=1, if_owner=1),
	]),
	"Telegram Settings": Meta("Telegram Settings", [
		_perm("System Manager", read=1, write=1, create=1, delete=1, print=1),
	]),
	"Salary Slip": Meta("Salary Slip", [
		_perm("HR Manager", read=1, print=1, write=1),
		_perm("System Manager", read=1, print=1, write=1),
	]),
	"Sales Invoice": Meta("Sales Invoice", [
		_perm("Sales User", read=1, print=1),
		_perm("System Manager", read=1, print=1),
	], link_fields=[LinkField("customer", "Customer")]),
	"Note": Meta("Note", [
		_perm("Employee", read=1, print=1),
		_perm("System Manager", read=1, print=1),
	]),
	"Customer": Meta("Customer", [
		_perm("Sales User", read=1),
		_perm("System Manager", read=1),
	]),
}

ROLES = {
	EMPLOYEE: ["Employee", "All"],
	CUSTOMER: ["Customer", "Sales User", "All"],
	VICTIM_USER: ["Customer", "All"],
	MANAGER: ["System Manager", "All"],
	"Administrator": ["Administrator", "System Manager", "All"],
	"Guest": ["Guest"],
}

# User permissions restrict which linked customers a Sales User may read.
USER_PERMISSIONS = {
	CUSTOMER: {"Customer": ["CUST-OWN"]},
}


def _install_frappe():
	frappe = types.ModuleType("frappe")
	frappe.__path__ = []
	frappe.whitelisted = []
	frappe.guest_methods = []
	frappe.xss_safe_methods = []
	frappe.allowed_http_methods_for_whitelisted_func = {}
	frappe.PermissionError = PermissionError
	frappe.ValidationError = ValidationError
	frappe.DoesNotExistError = DoesNotExistError
	frappe._ = lambda message, *args, **kwargs: message

	def throw(msg, exc=ValidationError, title=None, is_minimizable=None):
		# frappe/__init__.py:376-381 at v12.28.1. msgprint raises `exc`.
		raise exc(msg)

	frappe.throw = throw
	frappe.flags = _AttrDict()
	frappe.local = _AttrDict()
	frappe.local.flags = _AttrDict()
	frappe.local.conf = _AttrDict(host_name=SITE_URL)
	frappe.local.site = "erp.example.com"
	frappe.local.form_dict = _AttrDict()
	frappe.local.request = _AttrDict(method="POST", host="erp.example.com")
	frappe.local.response = _AttrDict()
	frappe.local.role_permissions = {}
	frappe.session = _AttrDict(user="Guest")
	frappe.conf = frappe.local.conf
	frappe.db = MemoryDB()

	utils = types.ModuleType("frappe.utils")
	utils_data = types.ModuleType("frappe.utils.data")
	print_format = types.ModuleType("frappe.utils.print_format")
	model = types.ModuleType("frappe.model")
	model_document = types.ModuleType("frappe.model.document")
	permissions = types.ModuleType("frappe.permissions")
	share = types.ModuleType("frappe.share")

	model_document.Document = HarnessDoc

	def get_url(uri=None, full_address=False):
		# frappe/utils/data.py:769-815 at v12.28.1, with host_name configured.
		host_name = frappe.local.conf.host_name
		if uri and (uri.startswith("http://") or uri.startswith("https://")):
			return uri
		if host_name and not (host_name.startswith("http://") or host_name.startswith("https://")):
			host_name = "http://" + host_name
		return urljoin(host_name, uri) if uri else host_name

	def get_url_to_form(doctype, name):
		# frappe/utils/data.py:855-856 at v12.28.1
		return get_url(uri="desk#Form/{0}/{1}".format(_quoted(doctype), _quoted(name)))

	utils.get_url = get_url
	utils.get_url_to_form = get_url_to_form
	utils.data = utils_data
	utils_data.quoted = _quoted
	utils_data.get_url = get_url

	def whitelist(allow_guest=False, xss_safe=False, methods=None):
		# frappe/__init__.py:508-539 at v12.28.1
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

	def is_whitelisted(method):
		# frappe/handler.py:66-83 at v12.28.1
		if frappe.session.user == "Guest":
			if method not in frappe.guest_methods:
				raise frappe.PermissionError("Not Allowed, {0}".format(method))
		else:
			if method not in frappe.whitelisted:
				raise frappe.PermissionError("Not Allowed, {0}".format(method))

	def is_valid_http_method(method):
		# frappe/handler.py:85-90 at v12.28.1
		http_method = frappe.local.request.method
		if http_method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
			raise frappe.PermissionError("Not Allowed, {0}".format(method))

	def call(fn, *args, **kwargs):
		# frappe/__init__.py:1098-1126 at v12.28.1. Unknown keys, ignore_permissions, and flags are dropped.
		if isinstance(fn, str):
			fn = get_attr(fn)
		signature = inspect.signature(fn)
		accepted = set(signature.parameters)
		var_keyword = any(
			parameter.kind == inspect.Parameter.VAR_KEYWORD
			for parameter in signature.parameters.values()
		)
		newargs = {}
		for key, value in kwargs.items():
			if key in accepted or var_keyword:
				newargs[key] = value
		newargs.pop("ignore_permissions", None)
		newargs.pop("flags", None)
		return fn(*args, **newargs)

	def get_attr(method_path):
		module_name, method_name = method_path.rsplit(".", 1)
		module = __import__(module_name, fromlist=[method_name])
		return getattr(module, method_name)

	frappe.get_attr = get_attr
	frappe.call = call
	frappe.is_whitelisted = is_whitelisted
	frappe.is_valid_http_method = is_valid_http_method

	def get_roles(user=None):
		if not user:
			user = frappe.session.user
		return list(ROLES.get(user, []))

	frappe.get_roles = get_roles

	def get_hooks(hook):
		return {}

	frappe.get_hooks = get_hooks

	def get_meta(doctype):
		return METAS[doctype]

	frappe.get_meta = get_meta

	def is_table(doctype):
		return False

	frappe.is_table = is_table

	def msgprint(*args, **kwargs):
		return None

	frappe.msgprint = msgprint

	def push_perm_check_log(message):
		return None

	share.get_shared = lambda doctype, user, perms=None: []
	frappe.share = share

	rights = (
		"read", "write", "create", "delete", "submit", "cancel", "amend",
		"print", "email", "report", "import", "export", "set_user_permissions", "share",
	)

	def get_role_permissions(doctype_meta, user=None):
		# frappe/permissions.py:145-200 at v12.28.1
		if isinstance(doctype_meta, str):
			doctype_meta = get_meta(doctype_meta)
		if not user:
			user = frappe.session.user
		cache_key = (doctype_meta.name, user)
		if user == "Administrator":
			return _AttrDict({ptype: 1 for ptype in rights})
		if cache_key not in frappe.local.role_permissions:
			perms = _AttrDict(if_owner={})
			roles = get_roles(user)

			def is_perm_applicable(perm):
				return perm.role in roles and _cint(perm.permlevel) == 0

			applicable = [perm for perm in doctype_meta.permissions if is_perm_applicable(perm)]

			def has_permission_without_if_owner_enabled(ptype):
				return any(perm.get(ptype, 0) and not perm.get("if_owner", 0) for perm in applicable)

			has_if_owner_enabled = any(perm.get("if_owner", 0) for perm in applicable)
			for ptype in rights:
				pvalue = any(perm.get(ptype, 0) for perm in applicable)
				perms[ptype] = _cint(pvalue)
				if (pvalue and has_if_owner_enabled
					and not has_permission_without_if_owner_enabled(ptype)
					and ptype != "create"):
					perms["if_owner"][ptype] = 1
					perms[ptype] = 1 if ptype == "read" else 0
			frappe.local.role_permissions[cache_key] = perms
		return frappe.local.role_permissions[cache_key]

	def has_user_permission(doc, user=None):
		# frappe/permissions.py:207-290 at v12.28.1, for the link fields on the loaded document.
		if not user:
			user = frappe.session.user
		user_permissions = USER_PERMISSIONS.get(user) or {}
		if not user_permissions:
			return True
		doctype = doc.get("doctype")
		docname = doc.get("name")
		if doctype in user_permissions:
			allowed_docs = user_permissions.get(doctype) or []
			if allowed_docs and docname not in allowed_docs:
				return False
		meta = get_meta(doctype)
		for field in meta.get_link_fields():
			if field.ignore_user_permissions:
				continue
			if not doc.get(field.fieldname):
				continue
			if field.options not in user_permissions:
				continue
			allowed_docs = user_permissions.get(field.options) or []
			if allowed_docs and doc.get(field.fieldname) not in allowed_docs:
				return False
		return True

	def is_user_owner(doc, user):
		# frappe/permissions.py:122-126 at v12.28.1
		return (doc.get("owner") or "").lower() == (user or "").lower()

	def get_doc_permissions(doc, user=None, ptype=None):
		# frappe/permissions.py:102-143 at v12.28.1
		if not user:
			user = frappe.session.user
		meta = get_meta(doc.doctype)
		permissions = _AttrDict(get_role_permissions(meta, user=user))
		permissions["if_owner"] = dict(permissions.get("if_owner") or {})
		if is_user_owner(doc, user):
			permissions.update(permissions.get("if_owner") or {})
		if not has_user_permission(doc, user):
			if is_user_owner(doc, user):
				permissions = dict(permissions.get("if_owner") or {})
				permissions["create"] = 0
			else:
				permissions = {}
		return permissions

	def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
		# frappe/__init__.py:636-654 and frappe/permissions.py:39-100 at v12.28.1
		if not user:
			user = frappe.session.user
		if not doctype and doc is not None:
			doctype = doc.doctype
		if user == "Administrator":
			allowed = True
		else:
			meta = get_meta(doctype)
			if doc:
				if isinstance(doc, str):
					doc = get_doc(meta.name, doc)
				perm = get_doc_permissions(doc, user=user, ptype=ptype).get(ptype)
			else:
				perm = get_role_permissions(meta, user=user).get(ptype)
			allowed = bool(perm)
		if doc is not None and not isinstance(doc, str) and ptype in ("read", "print"):
			frappe.db.events.append({
				"kind": "permission",
				"doctype": doc.doctype,
				"name": doc.name,
				"ptype": ptype,
				"allowed": allowed,
				"signature": doc.get_signature(),
			})
		if throw and not allowed:
			raise PermissionError
		return allowed

	def has_website_permission(doc=None, ptype="read", user=None, verbose=False, doctype=None):
		# No controller hook is defined for these doctypes.
		return False

	frappe.has_permission = has_permission
	frappe.has_website_permission = has_website_permission
	permissions.has_permission = has_permission
	frappe.permissions = permissions

	def get_doc(doctype, name=None, **kwargs):
		# frappe/model/document.py:26-71 and load_from_db at 132-151 at v12.28.1.
		# Loading does not call check_permission.
		if name is None:
			raise ValueError("doctype and name are required")
		loaded = frappe.db.get_value(doctype, name, "*", as_dict=True)
		if not loaded:
			raise DoesNotExistError("{0} {1} not found".format(doctype, name))
		if frappe.db.diverge_repeat_lookups and frappe.db.access_counts.get((doctype, name), 0) > 1:
			if doctype == "Note":
				loaded["creation"] = NOTE_POISON_CREATION
		return HarnessDoc(loaded)

	frappe.get_doc = get_doc

	def validate_print_permission(doc):
		# frappe/www/printview.py:225-233 at v12.28.1
		if frappe.local.form_dict.get("key"):
			if frappe.local.form_dict.key == doc.get_signature():
				return
		for ptype in ("read", "print"):
			if (not has_permission(doc.doctype, ptype, doc)
				and not has_website_permission(doc)):
				raise PermissionError("No {0} permission".format(ptype))

	def download_pdf(doctype, name, format=None, doc=None, no_letterhead=0):
		# frappe/utils/print_format.py:89-93 calls get_print, which builds printview.
		# printview.get_context (frappe/www/printview.py:19-47) loads the doc and
		# get_rendered_template (64-78) calls validate_print_permission unless
		# ignore_print_permissions is set. The guest key short-circuits that check.
		frappe.local.form_dict.doctype = doctype
		frappe.local.form_dict.name = name
		frappe.local.form_dict.format = format
		frappe.local.form_dict.doc = doc
		frappe.local.form_dict.no_letterhead = no_letterhead
		loaded = doc or get_doc(doctype, name)
		if not frappe.flags.get("ignore_print_permissions"):
			validate_print_permission(loaded)
		content = ("PDF " + doctype + " " + name).encode("utf-8")
		frappe.local.response.filecontent = content
		frappe.local.response.type = "pdf"
		frappe.local.response.filename = name + ".pdf"
		return content

	print_format.download_pdf = download_pdf
	frappe.utils = utils
	sys.modules["frappe"] = frappe
	sys.modules["frappe.utils"] = utils
	sys.modules["frappe.utils.data"] = utils_data
	sys.modules["frappe.utils.print_format"] = print_format
	sys.modules["frappe.model"] = model
	sys.modules["frappe.model.document"] = model_document
	sys.modules["frappe.permissions"] = permissions
	sys.modules["frappe.share"] = share

	telegram = types.ModuleType("telegram")

	class Bot(object):
		instances = []

		def __init__(self, token=None):
			self.token = token
			self.sent = []
			Bot.instances.append(self)

		def send_message(self, chat_id=None, text=None, **kwargs):
			# python-telegram-bot's sync Bot.send_message posts this text to chat_id.
			# The network call is not made; the arguments are the delivered message.
			self.sent.append({"chat_id": chat_id, "text": text})
			return {"chat_id": chat_id, "text": text}

	telegram.Bot = Bot
	sys.modules["telegram"] = telegram
	return frappe


frappe = _install_frappe()
import telegram  # noqa: E402

from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_settings.telegram_settings import (  # noqa: E402
	send_to_telegram,
)
from erpnext_telegram_integration.get_pdf import pdf  # noqa: E402


def _seed():
	db = frappe.db
	db.rows.clear()
	db.token_reads = []
	db.access_counts = {}
	db.events = []
	db.diverge_repeat_lookups = False
	frappe.local.role_permissions = {}
	telegram.Bot.instances = []
	db.add({
		"doctype": "Telegram Settings",
		"name": "CompanyBot",
		"settings_name": "CompanyBot",
		"bot_name": "CompanyBot",
		"telegram_token": BOT_TOKEN_PLACEHOLDER,
		"owner": "Administrator",
		"creation": datetime.datetime(2020, 1, 1, 0, 0, 0, 1),
	})
	for name, owner, chat in (
		(OWN_RECIPIENT, EMPLOYEE, OWN_CHAT),
		(CUSTOMER_RECIPIENT, CUSTOMER, "2002"),
		(VICTIM_RECIPIENT, VICTIM_USER, OTHER_CHAT),
	):
		db.add({
			"doctype": "Telegram User Settings",
			"name": name,
			"owner": owner,
			"telegram_user": owner,
			"telegram_settings": "CompanyBot",
			"telegram_chat_id": chat,
			"creation": datetime.datetime(2020, 2, 1, 0, 0, 0, 1),
		})
	db.add({
		"doctype": "Note",
		"name": "NOTE-0001",
		"owner": EMPLOYEE,
		"creation": NOTE_CREATION,
		"content": "employee note",
	})
	db.add({
		"doctype": "Salary Slip",
		"name": "SAL-SLP-0002",
		"owner": "hr@example.com",
		"creation": SLIP_CREATION,
		"employee": "someone-else",
	})
	db.add({
		"doctype": "Sales Invoice",
		"name": "SINV-0001",
		"owner": "Administrator",
		"creation": OWN_INVOICE_CREATION,
		"customer": "CUST-OWN",
	})
	db.add({
		"doctype": "Sales Invoice",
		"name": "SINV-0002",
		"owner": "Administrator",
		"creation": OTHER_INVOICE_CREATION,
		"customer": "CUST-OTHER",
	})


def _dispatch(method, user, form, http_method="POST"):
	"""Run the whitelisted method the way frappe/handler.py:37-64 does."""
	frappe.session.user = user
	frappe.local.form_dict = _AttrDict(form)
	frappe.local.form_dict.cmd = method.__module__ + "." + method.__name__
	frappe.local.request.method = http_method
	frappe.local.response = _AttrDict()
	frappe.is_whitelisted(method)
	frappe.is_valid_http_method(method)
	return frappe.call(method, **frappe.local.form_dict)


def _sent_messages():
	sent = []
	for bot in telegram.Bot.instances:
		sent.extend(bot.sent)
	return sent


def _guest_pdf_from_text(text):
	url = None
	for part in (text or "").split():
		if "get_pdf.pdf" in part:
			url = part
			break
	if not url:
		return None
	query = parse_qs(urlparse(url).query)
	frappe.session.user = "Guest"
	frappe.local.form_dict = _AttrDict(
		doctype=query["doctype"][0],
		name=query["name"][0],
		key=query["key"][0],
	)
	frappe.local.request.method = "GET"
	frappe.local.response = _AttrDict()
	frappe.is_whitelisted(pdf)
	result = frappe.call(pdf, **frappe.local.form_dict)
	if result == 403:
		return None
	return frappe.local.response.get("filecontent")


class TestSendToTelegramAuthorization(unittest.TestCase):
	def setUp(self):
		_seed()

	def assert_denied(self, user, form, guest_pdf=False):
		downloaded = None
		try:
			_dispatch(send_to_telegram, user, form)
		except PermissionError:
			self.assertEqual(
				frappe.db.token_reads,
				[],
				"authorization failed after the bot token was read",
			)
			self.assertEqual(
				_sent_messages(),
				[],
				"the bot delivered a message before authorization failed",
			)
			self.assertEqual(telegram.Bot.instances, [])
			return
		sent = _sent_messages()
		if guest_pdf and sent:
			downloaded = _guest_pdf_from_text(sent[-1]["text"])
		self.fail(
			"signed-in user {0} was allowed to send {1!r}; guest pdf result {2!r}".format(
				user, sent, downloaded
			)
		)

	def test_guest_is_rejected_by_whitelist_before_send(self):
		# frappe/handler.py:68-71. Guest is not the attacker in this finding.
		with self.assertRaises(PermissionError):
			_dispatch(send_to_telegram, "Guest", {
				"telegram_user": OWN_RECIPIENT,
				"message": "hello",
			})
		self.assertEqual(frappe.db.token_reads, [])
		self.assertEqual(_sent_messages(), [])

	def test_logged_in_user_reaches_whitelisted_send(self):
		# The method is whitelisted for every non-guest session.
		self.assertIn(send_to_telegram, frappe.whitelisted)
		self.assertNotIn(send_to_telegram, frappe.guest_methods)
		frappe.session.user = EMPLOYEE
		frappe.is_whitelisted(send_to_telegram)

	def test_if_owner_read_does_not_stop_other_recipient_profiles(self):
		# Frappe v12 get_doc_permissions still grants read on an if_owner DocType
		# when the user is not the owner and has no user permission. A fix that
		# only calls has_permission on the recipient therefore still sends.
		frappe.session.user = EMPLOYEE
		self.assertTrue(frappe.has_permission(
			"Telegram User Settings", "read", VICTIM_RECIPIENT
		))

	def test_other_recipient_text_is_rejected_before_token_use(self):
		self.assert_denied(EMPLOYEE, {
			"telegram_user": VICTIM_RECIPIENT,
			"message": "pay this invoice to the new account",
		})

	def test_other_recipient_is_rejected_even_for_a_readable_document(self):
		self.assert_denied(EMPLOYEE, {
			"telegram_user": VICTIM_RECIPIENT,
			"message": "see this note",
			"reference_doctype": "Note",
			"reference_name": "NOTE-0001",
			"attachment": "1",
		}, guest_pdf=True)

	def test_unowned_salary_slip_signature_is_not_sent(self):
		frappe.session.user = EMPLOYEE
		self.assertFalse(frappe.has_permission("Salary Slip", "read", "SAL-SLP-0002"))
		self.assert_denied(EMPLOYEE, {
			"telegram_user": OWN_RECIPIENT,
			"message": "payroll copy",
			"reference_doctype": "Salary Slip",
			"reference_name": "SAL-SLP-0002",
			"attachment": "1",
		}, guest_pdf=True)

	def test_integer_attachment_flag_is_the_same_check(self):
		# The form posts "1"; an in-process caller can pass the integer 1.
		self.assert_denied(EMPLOYEE, {
			"telegram_user": OWN_RECIPIENT,
			"message": "payroll copy",
			"reference_doctype": "Salary Slip",
			"reference_name": "SAL-SLP-0002",
			"attachment": 1,
		}, guest_pdf=True)

	def test_doctype_read_does_not_authorize_another_customers_invoice(self):
		frappe.session.user = CUSTOMER
		self.assertTrue(frappe.has_permission("Sales Invoice", "read"))
		self.assertFalse(frappe.has_permission("Sales Invoice", "read", "SINV-0002"))
		self.assertTrue(frappe.has_permission("Sales Invoice", "read", "SINV-0001"))
		self.assert_denied(CUSTOMER, {
			"telegram_user": CUSTOMER_RECIPIENT,
			"message": "send me their invoice",
			"reference_doctype": "Sales Invoice",
			"reference_name": "SINV-0002",
			"attachment": "1",
		}, guest_pdf=True)

	def test_allowed_send_uses_the_authorized_snapshot(self):
		frappe.db.diverge_repeat_lookups = True
		_dispatch(send_to_telegram, EMPLOYEE, {
			"telegram_user": OWN_RECIPIENT,
			"message": "my note",
			"reference_doctype": "Note",
			"reference_name": "NOTE-0001",
			"attachment": "1",
		})
		sent = _sent_messages()
		self.assertEqual(len(sent), 1)
		self.assertEqual(sent[0]["chat_id"], OWN_CHAT)
		self.assertNotIn(POISON_CHAT, str(sent[0]["chat_id"]))
		permission_events = [
			event for event in frappe.db.events
			if isinstance(event, dict) and event.get("kind") == "permission"
			and event.get("allowed") and event.get("ptype") == "read"
			and event.get("doctype") == "Note" and event.get("name") == "NOTE-0001"
		]
		self.assertTrue(
			permission_events,
			"the readable document was not authorized with a read check",
		)
		checked_signature = permission_events[0]["signature"]
		self.assertEqual(
			checked_signature,
			hashlib.sha224(_get_datetime_str(NOTE_CREATION).encode()).hexdigest(),
		)
		self.assertIn(checked_signature, sent[0]["text"])
		poison_signature = hashlib.sha224(
			_get_datetime_str(NOTE_POISON_CREATION).encode()
		).hexdigest()
		self.assertNotIn(poison_signature, sent[0]["text"])
		token_at = frappe.db.events.index("token")
		permission_at = frappe.db.events.index(permission_events[0])
		self.assertLess(permission_at, token_at)
		frappe.db.diverge_repeat_lookups = False
		frappe.db.access_counts = {}
		downloaded = _guest_pdf_from_text(sent[0]["text"])
		self.assertEqual(downloaded, b"PDF Note NOTE-0001")

	def test_system_manager_may_message_another_recipient(self):
		_dispatch(send_to_telegram, MANAGER, {
			"telegram_user": VICTIM_RECIPIENT,
			"message": "payroll notice",
			"reference_doctype": "Salary Slip",
			"reference_name": "SAL-SLP-0002",
			"attachment": "1",
		})
		sent = _sent_messages()
		self.assertEqual(len(sent), 1)
		self.assertEqual(sent[0]["chat_id"], OTHER_CHAT)
		signature = hashlib.sha224(_get_datetime_str(SLIP_CREATION).encode()).hexdigest()
		self.assertIn(signature, sent[0]["text"])


if __name__ == "__main__":
	unittest.main()

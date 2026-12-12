# -*- coding: utf-8 -*-
"""Alert failures must not cancel the document save or form load that triggered them.

These tests fail while a Telegram or SMS alert can abort the caller. They pass
once alert failures are logged and the original save or form load continues,
and once form load is no longer hooked.

Run from the repository root:

    python -m unittest erpnext_telegram_integration.tests.test_failing_alert_does_not_block_document
"""
from __future__ import unicode_literals

import importlib
import sys
import types
import unittest

# Events the runner maps to "Send Alert On", from run_telegram_notifications
# and run_sms_notifications. Form load ("onload") is not one of them.
EVENTS_THAT_SEND_ALERTS = {
	"on_update": "Save",
	"after_insert": "New",
	"on_submit": "Submit",
	"on_cancel": "Cancel",
	"validate": "Value Change",
	"before_change": "Value Change",
	"before_update_after_submit": "Value Change",
}

TELEGRAM_HOOK = (
	"erpnext_telegram_integration.erpnext_telegram_integration.doctype."
	"telegram_notification.telegram_notification.run_telegram_notifications"
)
SMS_HOOK = (
	"erpnext_telegram_integration.erpnext_telegram_integration.doctype."
	"sms_notification.sms_notification.run_sms_notifications"
)

# Methods registered in hooks.py that are not a "Send Alert On" event.
# A Method alert can name any of them, including form load.
METHOD_TRIGGERS = (
	"onload",
	"before_insert",
	"before_naming",
	"before_validate",
	"before_save",
	"autoname",
	"on_trash",
	"on_update_after_submit",
	"on_change",
)


class _Dict(dict):
	"""Attribute access used by frappe._dict. Missing keys are None."""

	def __getattr__(self, key):
		return self.get(key)

	def __setattr__(self, key, value):
		self[key] = value


class ValidationError(Exception):
	http_status_code = 417


class Transaction(object):
	def __init__(self):
		self.writes = 0
		self.committed = False
		self.rolled_back = False

	def db_update(self):
		self.writes += 1

	def commit(self):
		self.committed = True

	def rollback(self):
		self.writes = 0
		self.rolled_back = True
		self.committed = False


def _install_frappe_stand_in():
	"""Install the Frappe 12 document, template, and request behavior.

	Built from frappe version-12 commit 9eeb48ea73bcf623f887919f140b11302ee79986:
	frappe/utils/jinja.py validate_template and render_template,
	frappe/__init__.py throw, msgprint, and safe_eval,
	frappe/model/base_document.py is_new.
	"""
	existing = sys.modules.get("frappe")
	if existing is not None and getattr(existing, "__file__", None):
		raise RuntimeError(
			"Import this test module before a real Frappe process, and run it with "
			"python -m unittest from the repository root."
		)

	from jinja2 import DebugUndefined, TemplateError, TemplateSyntaxError
	from jinja2.sandbox import SandboxedEnvironment

	def throw(msg, exc=ValidationError, title=None, is_minimizable=None):
		# frappe/__init__.py throw -> msgprint(..., raise_exception=exc)
		msgprint(msg, raise_exception=exc, title=title, indicator="red", is_minimizable=is_minimizable)

	def msgprint(msg, title=None, raise_exception=0, as_table=False, indicator=None, alert=False, primary_action=None, is_minimizable=None):
		# Raises the exception class with the message. Does not commit.
		if raise_exception:
			if inspect_isclass(raise_exception) and issubclass(raise_exception, Exception):
				raise raise_exception(msg)
			raise ValidationError(msg)

	def inspect_isclass(obj):
		return isinstance(obj, type)

	def safe_eval(code, eval_globals=None, eval_locals=None):
		# frappe/__init__.py safe_eval. Unsafe names and "__" are rejected.
		whitelisted_globals = {
			"int": int,
			"float": float,
			"long": int,
			"round": round,
		}
		unsafe_attributes = {
			"gi_frame", "gi_code",
			"cr_frame", "cr_code", "cr_origin",
			"ag_code", "ag_frame",
			"tb_frame", "tb_next",
			"format", "format_map",
		}
		for attribute in unsafe_attributes:
			if attribute in code:
				throw('Illegal rule {0}. Cannot use "{1}"'.format(code, attribute))
		if "__" in code:
			throw('Illegal rule {0}. Cannot use "__"'.format(code))
		if not eval_globals:
			eval_globals = {}
		eval_globals["__builtins__"] = {}
		eval_globals.update(whitelisted_globals)
		return eval(code, eval_globals, eval_locals)  # noqa: S307 - Frappe safe_eval

	def _jenv():
		return SandboxedEnvironment(undefined=DebugUndefined)

	def validate_template(html):
		# Compiles the template. A later division by zero is not a syntax error.
		if html is None:
			return
		try:
			_jenv().from_string(html)
		except TemplateSyntaxError as exc:
			msgprint("Line {0}: {1}".format(exc.lineno, exc.message))
			throw("Syntax error in template")

	def render_template(template, context, is_path=None, safe_render=True):
		# Executes the template. Only TemplateError is converted; other errors propagate.
		if not template:
			return ""
		if (is_path or (isinstance(template, str) and (
			template.startswith("templates/")
			or (template.endswith(".html") and "\n" not in template)
		))):
			return _jenv().from_string(template).render(context)
		if safe_render and isinstance(template, str) and ".__" in template:
			throw("Illegal template")
		try:
			return _jenv().from_string(template).render(context)
		except TemplateError:
			throw(title="Jinja Template Error", msg=template)

	def parse_val(value):
		return value

	frappe_mod = types.ModuleType("frappe")
	frappe_mod.throw = throw
	frappe_mod.msgprint = msgprint
	frappe_mod.safe_eval = safe_eval
	frappe_mod.render_template = render_template
	frappe_mod.ValidationError = ValidationError
	frappe_mod.flags = _Dict()
	frappe_mod._ = lambda message: message
	frappe_mod.whitelist = _whitelist
	frappe_mod.get_traceback = lambda: "traceback"
	frappe_mod.log_error = lambda message=None, title=None: _Dict(name="error-log")
	frappe_mod.session = _Dict(user="sales.manager@example.com")
	frappe_mod.cache = lambda: _CACHE
	frappe_mod.new_doc = _new_doc
	frappe_mod.get_doc = _get_doc
	frappe_mod.get_all = _get_all
	frappe_mod.get_meta = _get_meta
	frappe_mod.get_single = lambda name: Document(sms_gateway_url="https://sms.example.invalid")
	frappe_mod.get_value = lambda *args, **kwargs: "party"
	frappe_mod.db = _Dict(get_value=_db_get_value)

	utils = types.ModuleType("frappe.utils")
	utils.validate_email_address = lambda value: value
	utils.nowdate = lambda: "2026-12-12"
	utils.parse_val = parse_val
	utils.is_html = lambda value: False
	utils.add_to_date = lambda *args, **kwargs: "2026-12-12"
	utils.get_link_to_form = lambda doctype, name: "{0}/{1}".format(doctype, name)
	utils.get_url_to_form = lambda doctype, name: "https://example.invalid/{0}/{1}".format(doctype, name)
	utils.md_to_html = lambda value: value
	data = types.ModuleType("frappe.utils.data")
	data.quoted = lambda value: value
	utils.data = data
	jinja = types.ModuleType("frappe.utils.jinja")
	jinja.validate_template = validate_template
	utils.jinja = jinja
	frappe_mod.utils = utils

	model_document = types.ModuleType("frappe.model.document")
	model_document.Document = Document
	modules_utils = types.ModuleType("frappe.modules.utils")
	modules_utils.export_module_json = lambda *args, **kwargs: None
	modules_utils.get_doc_module = lambda *args, **kwargs: None

	sms_settings = types.ModuleType("frappe.core.doctype.sms_settings.sms_settings")
	sms_settings.send_sms = lambda *args, **kwargs: None
	contact = types.ModuleType("frappe.contacts.doctype.contact.contact")
	contact.get_default_contact = lambda *args, **kwargs: None
	contact.get_contact_details = lambda *args, **kwargs: {}

	sys.modules["frappe"] = frappe_mod
	sys.modules["frappe.utils"] = utils
	sys.modules["frappe.utils.data"] = data
	sys.modules["frappe.utils.jinja"] = jinja
	sys.modules["frappe.model"] = types.ModuleType("frappe.model")
	sys.modules["frappe.model.document"] = model_document
	sys.modules["frappe.modules"] = types.ModuleType("frappe.modules")
	sys.modules["frappe.modules.utils"] = modules_utils
	sys.modules["frappe.core"] = types.ModuleType("frappe.core")
	sys.modules["frappe.core.doctype"] = types.ModuleType("frappe.core.doctype")
	sys.modules["frappe.core.doctype.sms_settings"] = types.ModuleType("frappe.core.doctype.sms_settings")
	sys.modules["frappe.core.doctype.sms_settings.sms_settings"] = sms_settings
	sys.modules["frappe.contacts"] = types.ModuleType("frappe.contacts")
	sys.modules["frappe.contacts.doctype"] = types.ModuleType("frappe.contacts.doctype")
	sys.modules["frappe.contacts.doctype.contact"] = types.ModuleType("frappe.contacts.doctype.contact")
	sys.modules["frappe.contacts.doctype.contact.contact"] = contact

	if "six" not in sys.modules:
		six = types.ModuleType("six")
		six.string_types = (str,)
		sys.modules["six"] = six

	telegram = types.ModuleType("telegram")
	telegram.Bot = lambda token=None: None
	sys.modules["telegram"] = telegram

	if "bs4" not in sys.modules:
		bs4 = types.ModuleType("bs4")

		class BeautifulSoup(object):
			def __init__(self, *args, **kwargs):
				pass

			def get_text(self, *args, **kwargs):
				return ""

		bs4.BeautifulSoup = BeautifulSoup
		sys.modules["bs4"] = bs4


def _whitelist(*args, **kwargs):
	def decorator(fn):
		fn.whitelisted = True
		return fn

	if args and callable(args[0]):
		return decorator(args[0])
	return decorator


class Document(object):
	def __init__(self, *args, **kwargs):
		self.flags = _Dict()
		if args and isinstance(args[0], dict):
			for key, value in args[0].items():
				setattr(self, key, value)
		for key, value in kwargs.items():
			setattr(self, key, value)

	def get(self, key, default=None):
		return getattr(self, key, default)

	def is_new(self):
		# frappe/model/base_document.py is_new
		return self.get("__islocal")

	def db_set(self, *args, **kwargs):
		return None

	def insert(self, ignore_permissions=None, **kwargs):
		# Extra Notification Log is written after a successful send.
		return self


_CACHE = _Dict()
_CACHE_BOX = {}
_ALERTS = {"Telegram Notification": {}, "SMS Notification": {}}
_DB_VALUES = {}
_BUSINESS_DOCS = {}


def _cache_hget(key, field):
	return _CACHE_BOX.get((key, field))


def _cache_hset(key, field, value):
	_CACHE_BOX[(key, field)] = value


def _cache_hdel(key, field):
	_CACHE_BOX.pop((key, field), None)


_CACHE.hget = _cache_hget
_CACHE.hset = _cache_hset
_CACHE.hdel = _cache_hdel


def _new_doc(doctype):
	# frappe/model/create_new.py make_new_doc starts from __islocal and no name.
	return Document(doctype=doctype, __islocal=1, name=None, docstatus=0)


def _get_doc(*args, **kwargs):
	if len(args) == 1 and isinstance(args[0], dict):
		return Document(**args[0])
	doctype = args[0]
	name = args[1] if len(args) > 1 else None
	stored = _ALERTS.get(doctype, {}).get(name)
	if stored is not None:
		return stored
	return _BUSINESS_DOCS[(doctype, name)]


def _get_all(doctype, fields=None, filters=None):
	filters = filters or {}
	rows = []
	for alert in _ALERTS.get(doctype, {}).values():
		if filters.get("enabled") and not alert.enabled:
			continue
		if filters.get("document_type") and alert.document_type != filters.get("document_type"):
			continue
		rows.append(_Dict(name=alert.name, event=alert.event, method=getattr(alert, "method", None)))
	return rows


def _get_meta(doctype):
	# User and Sales Invoice are not child tables. Email Queue is the forbidden type.
	return _Dict(name=doctype, istable=False)


def _db_get_value(doctype, name, fieldname, **kwargs):
	if isinstance(fieldname, str):
		return _DB_VALUES.get((doctype, name, fieldname))
	return None


_install_frappe_stand_in()

from erpnext_telegram_integration.hooks import doc_events  # noqa: E402
from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification import (  # noqa: E402
	telegram_notification as telegram_module,
)
from erpnext_telegram_integration.erpnext_telegram_integration.doctype.sms_notification import (  # noqa: E402
	sms_notification as sms_module,
)


def _load_hook(method_string):
	# frappe/__init__.py get_attr after the installed-app check.
	module_name, method_name = method_string.rsplit(".", 1)
	module = importlib.import_module(module_name)
	return getattr(module, method_name)


def _run_hooks(doc, method):
	"""Call wildcard and doctype handlers the way Document.hook does, without catching."""
	handlers = doc_events.get(doc.doctype, {}).get(method, []) + doc_events.get("*", {}).get(method, [])
	for handler in handlers:
		_load_hook(handler)(doc, method)


def _request(run):
	"""Mirror frappe/app.py: commit only when the request does not raise, otherwise roll back.

	Desk save (frappe/desk/form/save.py savedocs) re-raises after printing the traceback,
	so a hook exception never reaches send_updated_docs.
	"""
	tx = Transaction()
	rollback = True
	try:
		run(tx)
	except Exception:
		pass
	else:
		tx.commit()
		rollback = False
	finally:
		if rollback:
			tx.rollback()
	return tx


class AlertFailureTestCase(unittest.TestCase):
	def setUp(self):
		_CACHE_BOX.clear()
		_DB_VALUES.clear()
		_BUSINESS_DOCS.clear()
		_ALERTS["Telegram Notification"].clear()
		_ALERTS["SMS Notification"].clear()
		self.sent = []
		telegram_module.send_to_telegram = lambda **kwargs: self.sent.append(kwargs)
		sms_module.send_sms = lambda **kwargs: self.sent.append(kwargs)

	def _victim(self, doctype, name="USER-0001"):
		doc = Document(
			doctype=doctype,
			name=name,
			status="Submitted",
			docstatus=0,
			__islocal=None,
		)
		_BUSINESS_DOCS[(doctype, name)] = doc
		_DB_VALUES[(doctype, name, "status")] = "Draft"
		return doc

	def _store_telegram(self, **overrides):
		data = dict(
			doctype="Telegram Notification",
			name="user-alert",
			enabled=1,
			channel="Telegram",
			document_type="User",
			event="Save",
			method=None,
			subject="Invoice {{ doc.name }}",
			message="{{ 1/0 }}",
			condition=None,
			is_standard=0,
			dynamic_recipients=0,
			telegram_user=None,
			attach_print=0,
			set_property_after_alert=None,
			value_changed="status",
		)
		data.update(overrides)
		alert = telegram_module.TelegramNotification(**data)
		# Saving the notification parses the template and stores the rule.
		alert.validate()
		_ALERTS["Telegram Notification"][alert.name] = alert
		return alert

	def _store_sms(self, **overrides):
		data = dict(
			doctype="SMS Notification",
			name="sms-alert",
			enabled=1,
			channel="SMS",
			document_type="User",
			event="Save",
			method=None,
			subject="Invoice {{ doc.name }}",
			message="{{ 1/0 }}",
			condition=None,
			is_standard=0,
			dynamic_recipients=0,
			recipients=None,
			attach_print=0,
			set_property_after_alert=None,
			value_changed="status",
		)
		data.update(overrides)
		alert = sms_module.SMSNotification(**data)
		alert.validate()
		_ALERTS["SMS Notification"][alert.name] = alert
		return alert

	def _save_through_hooks(self, doc, method):
		def run(tx):
			# _save writes the row, then run_post_save_methods -> run_method(method).
			tx.db_update()
			_run_hooks(doc, method)
			# savedocs also calls run_onload before it returns the document.

			if method == "on_update":
				_run_hooks(doc, "onload")

		return _request(run)

	def _open_through_hooks(self, doc):
		def run(tx):
			# getdoc -> run_onload -> run_method("onload"). No write.
			_run_hooks(doc, "onload")
			tx.db_update()

		return _request(run)


class TestTelegramAlertDoesNotBlockDocuments(AlertFailureTestCase):
	def test_raising_message_can_be_stored_and_user_save_still_commits(self):
		self._store_telegram(document_type="User", event="Save", message="{{ 1/0 }}")
		# The notification's own save targets a different DocType, so it is stored.
		notification = Document(doctype="Telegram Notification", name="user-alert", __islocal=None)
		stored = self._save_through_hooks(notification, "on_update")
		self.assertTrue(stored.committed, "saving the alert itself was rolled back")
		self.assertFalse(stored.rolled_back)

		victim = self._victim("User")
		outcome = self._save_through_hooks(victim, "on_update")
		self.assertTrue(outcome.committed)
		self.assertFalse(outcome.rolled_back)
		self.assertGreater(outcome.writes, 0)

	def test_raising_subject_does_not_cancel_sales_invoice_save(self):
		self._store_telegram(
			name="invoice-alert",
			document_type="Sales Invoice",
			event="Save",
			subject="{{ 1/0 }}",
			message="plain text",
		)
		victim = self._victim("Sales Invoice", name="SINV-0001")
		outcome = self._save_through_hooks(victim, "on_update")
		self.assertTrue(outcome.committed)
		self.assertFalse(outcome.rolled_back)

	def test_condition_that_passes_on_an_empty_document_does_not_cancel_save(self):
		# doc.name is empty on the temporary document used at save time, and set
		# on the document that later triggers the alert.
		self._store_telegram(
			name="condition-alert",
			document_type="User",
			event="Save",
			subject="plain",
			message="plain",
			condition="doc.name and (1/0)",
		)
		victim = self._victim("User")
		outcome = self._save_through_hooks(victim, "on_update")
		self.assertTrue(outcome.committed)
		self.assertFalse(outcome.rolled_back)

	def test_mapped_events_do_not_cancel_the_document_operation(self):
		for method, event in EVENTS_THAT_SEND_ALERTS.items():
			with self.subTest(method=method, event=event):
				_CACHE_BOX.clear()
				_ALERTS["Telegram Notification"].clear()
				self._store_telegram(
					name="event-alert",
					document_type="User",
					event=event,
					message="{{ 1/0 }}",
				)
				victim = self._victim("User")
				outcome = self._save_through_hooks(victim, method)
				self.assertTrue(outcome.committed)
				self.assertFalse(outcome.rolled_back)

	def test_method_triggers_do_not_cancel_the_document_operation(self):
		for method in METHOD_TRIGGERS:
			with self.subTest(method=method):
				_CACHE_BOX.clear()
				_ALERTS["Telegram Notification"].clear()
				self._store_telegram(
					name="method-alert",
					document_type="User",
					event="Method",
					method=method,
					subject="plain",
					message="{{ 1/0 }}",
				)
				victim = self._victim("User")
				direct = _request(lambda tx, method=method, victim=victim: (
					tx.db_update(),
					telegram_module.run_telegram_notifications(victim, method),
				))
				self.assertTrue(direct.committed, method)
				self.assertFalse(direct.rolled_back, method)

	def test_opening_a_document_is_not_cancelled_by_an_onload_alert(self):
		self._store_telegram(
			name="onload-alert",
			document_type="User",
			event="Method",
			method="onload",
			subject="plain",
			message="{{ 1/0 }}",
		)
		victim = self._victim("User")
		outcome = self._open_through_hooks(victim)
		self.assertTrue(outcome.committed)
		self.assertFalse(outcome.rolled_back)

	def test_successful_alert_still_sends_and_commits(self):
		self._store_telegram(
			name="ok-alert",
			document_type="User",
			event="Save",
			subject="Hello",
			message="Document {{ doc.name }}",
			telegram_user="telegram-user-settings-row",
		)
		victim = self._victim("User")
		outcome = self._save_through_hooks(victim, "on_update")
		self.assertTrue(outcome.committed)
		self.assertFalse(outcome.rolled_back)
		self.assertEqual(len(self.sent), 1)


class TestSmsAlertDoesNotBlockDocuments(AlertFailureTestCase):
	def test_raising_sms_message_does_not_cancel_save(self):
		self._store_sms(document_type="User", event="Save", message="{{ 1/0 }}")
		victim = self._victim("User")
		outcome = self._save_through_hooks(victim, "on_update")
		self.assertTrue(outcome.committed)
		self.assertFalse(outcome.rolled_back)

	def test_raising_sms_condition_does_not_cancel_save(self):
		self._store_sms(
			name="sms-condition",
			document_type="Sales Invoice",
			event="Save",
			subject="plain",
			message="plain",
			condition="doc.name and (1/0)",
		)
		victim = self._victim("Sales Invoice", name="SINV-0001")
		outcome = self._save_through_hooks(victim, "on_update")
		self.assertTrue(outcome.committed)
		self.assertFalse(outcome.rolled_back)

	def test_sms_method_and_mapped_events_do_not_cancel(self):
		cases = [(method, event) for method, event in EVENTS_THAT_SEND_ALERTS.items()]
		cases.extend((method, "Method") for method in METHOD_TRIGGERS)
		for method, event in cases:
			with self.subTest(method=method, event=event):
				_CACHE_BOX.clear()
				_ALERTS["SMS Notification"].clear()
				self._store_sms(
					name="sms-event",
					document_type="User",
					event=event,
					method=method if event == "Method" else None,
					message="{{ 1/0 }}",
				)
				victim = self._victim("User")
				direct = _request(lambda tx, method=method, victim=victim: (
					tx.db_update(),
					sms_module.run_sms_notifications(victim, method),
				))
				self.assertTrue(direct.committed, "{0} {1}".format(event, method))
				self.assertFalse(direct.rolled_back, "{0} {1}".format(event, method))


class TestAlertHooks(unittest.TestCase):
	def test_form_load_is_not_hooked(self):
		onload = doc_events["*"].get("onload", [])
		self.assertNotIn(TELEGRAM_HOOK, onload)
		self.assertNotIn(SMS_HOOK, onload)

	def test_events_that_send_alerts_stay_hooked(self):
		for method in EVENTS_THAT_SEND_ALERTS:
			handlers = doc_events["*"].get(method, [])
			self.assertIn(TELEGRAM_HOOK, handlers, method)
			self.assertIn(SMS_HOOK, handlers, method)

	def test_runner_is_invoked_for_a_hooked_save(self):
		# The wildcard save hook is the function the desk calls. Resolving the
		# string must land on the runner that these tests exercise.
		self.assertIs(
			_load_hook(TELEGRAM_HOOK),
			telegram_module.run_telegram_notifications,
		)
		self.assertIs(
			_load_hook(SMS_HOOK),
			sms_module.run_sms_notifications,
		)


if __name__ == "__main__":
	unittest.main()

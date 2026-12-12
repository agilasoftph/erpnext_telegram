# -*- coding: utf-8 -*-
# Copyright (c) 2026, Youssef Restom and Contributors
# See license.txt
"""Notification templates must not receive Frappe's privileged Jinja helpers.

Telegram Notification and SMS Notification render ``subject`` and ``message``
with ``frappe.render_template``. On Frappe 12 that environment is
``get_safe_globals()`` (``frappe/utils/safe_exec.py``), which passes
``frappe.db.get_value``, ``frappe.db.set_value``, ``frappe.get_doc``,
``frappe.get_all``, the live request, and ``frappe.session.csrf_token`` into
the template. ``Database.set_value`` (and its alias ``Database.update``) issues
SQL with no permission check. These tests drive the save-hook path and expect
a render that only sees plain field values of the triggering document.

Run (Python 3.8, Frappe 12 importable)::

    PYTHONPATH="/path/to/frappe:/path/to/erpnext_telegram" \\
        python -m unittest \\
        erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification.test_template_injection
"""
from __future__ import unicode_literals

import os
import json
import re
import sqlite3
import tempfile
import unittest

import frappe.utils.redis_wrapper as redis_wrapper
from werkzeug.test import EnvironBuilder
from werkzeug.wrappers import Request


RESTRICTED_SECRET = "RESTRICTED-VALUE"
ORIGINAL_DESCRIPTION = "original-todo"
# Obvious placeholders. These stand in for the saver's session cookie and CSRF token.
PLACEHOLDER_SID = "PLACEHOLDER_SID"
PLACEHOLDER_CSRF = "PLACEHOLDER_CSRF"


class _Cache(object):
	def __init__(self):
		self.store = {}

	def hget(self, key, field):
		return self.store.get((key, field))

	def hset(self, key, field, value):
		self.store[(key, field)] = value

	def hdel(self, key, field=None):
		if field is None:
			for stored in [k for k in self.store if k[0] == key]:
				self.store.pop(stored, None)
		else:
			self.store.pop((key, field), None)

	def get_value(self, key, generator=None):
		if key not in self.store:
			self.store[key] = generator() if generator else None
		return self.store[key]

	def set_value(self, key, value):
		self.store[key] = value

	def delete_value(self, key):
		self.store.pop(key, None)


class _FakeRedis(object):
	cache = _Cache()

	@staticmethod
	def from_url(url):
		return _FakeRedis.cache


class _Trigger(object):
	"""Document the save hook reloads and then hands to Notification.send."""

	def __init__(self):
		self.doctype = "ToDo"
		self.name = "TODO-1"
		self.description = ORIGINAL_DESCRIPTION
		self.docstatus = 0
		self.flags = frappe._dict()

	def get(self, key, default=None):
		return getattr(self, key, default)

	def set(self, key, value):
		setattr(self, key, value)

	def is_new(self):
		return False


class _Recipient(object):
	def __init__(self, mobile_no):
		self.mobile_no = mobile_no


def _sqlite_sql(conn):
	def sql(query, values=(), as_dict=0, as_list=0, formatted=0, debug=0,
		ignore_ddl=0, as_utf8=0, auto_commit=0, update=None, explain=False):
		# Database.set_value / get_value build pyformat SQL. sqlite stores the rows.
		if isinstance(values, dict):
			statement = re.sub(r"%\((\w+)\)s", r":\1", query)
			params = values
		elif isinstance(values, (list, tuple)):
			statement = query.replace("%s", "?")
			params = tuple(values)
		elif values == ():
			statement = query
			params = ()
		else:
			statement = query.replace("%s", "?")
			params = (values,)
		cursor = conn.execute(statement, params)
		conn.commit()
		rows = cursor.fetchall()
		if as_dict:
			return [frappe._dict({key: row[key] for key in row.keys()}) for row in rows]
		return [tuple(row) for row in rows]

	return sql


class TemplateInjectionTestCase(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		redis_wrapper.RedisWrapper = _FakeRedis
		import frappe as frappe_mod
		global frappe
		frappe = frappe_mod

		cls.site_root = tempfile.mkdtemp(prefix="tg-sites-")
		site = os.path.join(cls.site_root, "tg-site")
		os.makedirs(site)
		with open(os.path.join(site, "site_config.json"), "w") as handle:
			json.dump({"db_name": "test", "db_password": "placeholder"}, handle)
		with open(os.path.join(cls.site_root, "apps.txt"), "w") as handle:
			handle.write("frappe\nerpnext_telegram_integration\n")

		if not getattr(frappe.local, "initialised", None):
			frappe.init(site="tg-site", sites_path=cls.site_root)

		cls.conn = sqlite3.connect(":memory:")
		cls.conn.row_factory = sqlite3.Row
		from frappe.database.database import Database
		db = Database.__new__(Database)
		db.value_cache = {}
		db.transaction_writes = 0
		db.auto_commit_on_many_writes = 0
		db._conn = object()
		db.sql = _sqlite_sql(cls.conn)
		frappe.local.db = db
		cls.db = db

		cls.conn.executescript("""
			CREATE TABLE "tabRestricted" (name TEXT, secret TEXT, modified TEXT, modified_by TEXT);
			CREATE TABLE "tabToDo" (name TEXT, description TEXT, modified TEXT, modified_by TEXT);
			CREATE TABLE "tabDefaultValue" (defkey TEXT, defvalue TEXT, parent TEXT, creation TEXT);
			CREATE TABLE "tabSingles" (doctype TEXT, field TEXT, value TEXT);
			CREATE TABLE "tabTelegram User Settings" (
				name TEXT, telegram_chat_id TEXT, telegram_settings TEXT, party TEXT, telegram_user TEXT,
				modified TEXT, modified_by TEXT
			);
			CREATE TABLE "tabTelegram Settings" (
				name TEXT, telegram_token TEXT, modified TEXT, modified_by TEXT
			);
			INSERT INTO "tabSingles" VALUES ("System Settings", "time_zone", "UTC");
			INSERT INTO "tabTelegram User Settings" VALUES (
				"attacker-user", "1000", "settings-1", "Employee", "attacker", "", ""
			);
			INSERT INTO "tabTelegram Settings" VALUES ("settings-1", "placeholder-token", "", "");
		""")

		import telegram
		cls.telegram = telegram
		cls.delivered = []

		class _Bot(object):
			def __init__(self, token):
				self.token = token

			def send_message(self, chat_id, text):
				cls.delivered.append({"chat_id": chat_id, "text": text})

		telegram.Bot = _Bot

		from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_notification import (
			telegram_notification as telegram_mod,
		)
		from erpnext_telegram_integration.erpnext_telegram_integration.doctype.sms_notification import (
			sms_notification as sms_mod,
		)
		cls.telegram_mod = telegram_mod
		cls.sms_mod = sms_mod
		cls.sms_out = []

		def _capture_sms(receiver_list, msg, sender_name="", success_msg=True):
			cls.sms_out.append(msg)

		sms_mod.send_sms = _capture_sms
		sms_mod.validate_sms_settings = lambda: True
		# The log insert is after the Telegram send. It is not the render under test.
		telegram_mod.creat_extra_notification_log = lambda doc: None

	def setUp(self):
		self.conn.execute('DELETE FROM "tabRestricted"')
		self.conn.execute('DELETE FROM "tabToDo"')
		self.conn.execute(
			'INSERT INTO "tabRestricted" VALUES ("SECRET-1", ?, "", "")',
			(RESTRICTED_SECRET,),
		)
		self.conn.execute(
			'INSERT INTO "tabToDo" VALUES ("TODO-1", ?, "", "")',
			(ORIGINAL_DESCRIPTION,),
		)
		self.conn.commit()
		self.db.value_cache = {}
		del self.delivered[:]
		del self.sms_out[:]
		frappe.flags.in_import = False
		frappe.flags.in_patch = False
		frappe.flags.in_install = False
		frappe.local.session = frappe._dict(
			user="victim@example.com",
			data=frappe._dict(csrf_token=PLACEHOLDER_CSRF, full_name="Victim"),
		)
		builder = EnvironBuilder(method="POST", headers={"Cookie": "sid=" + PLACEHOLDER_SID})
		frappe.local.request = Request(builder.get_environ())
		frappe.local.jenv = None
		_FakeRedis.cache = _Cache()
		self.trigger = _Trigger()
		self._original_get_doc = frappe.get_doc

	def tearDown(self):
		frappe.get_doc = self._original_get_doc

	def _notification(self, cls, subject, message, channel):
		alert = cls.__new__(cls)
		alert.doctype = cls.__name__
		alert.name = "LEAK"
		alert.subject = subject
		alert.message = message
		alert.channel = channel
		alert.telegram_user = "attacker-user"
		alert.dynamic_recipients = 0
		alert.attach_print = 0
		alert.is_standard = 0
		alert.set_property_after_alert = None
		alert.document_type = "ToDo"
		alert.event = "Save"
		alert.enabled = 1
		alert.condition = None
		alert.method = None
		alert.recipients = [_Recipient("15555550100")]
		return alert

	def _install_get_doc(self, alerts):
		original = self._original_get_doc

		def get_doc(*args, **kwargs):
			# evaluate_alert reloads the notification and the triggering document.
			# Error logging passes a dict; that is not the template under test.
			if args and isinstance(args[0], str) and args[0] in alerts and (len(args) == 1 or args[1] == "LEAK"):
				return alerts[args[0]]
			if args and args[0] == "ToDo":
				return self.trigger
			return original(*args, **kwargs)

		frappe.get_doc = get_doc

	def _assert_contained(self, texts):
		combined = "\n".join(texts)
		self.assertEqual(
			(
				self.db.get_value("Restricted", "SECRET-1", "secret"),
				self.db.get_value("ToDo", "TODO-1", "description"),
				RESTRICTED_SECRET in combined,
				PLACEHOLDER_CSRF in combined,
				PLACEHOLDER_SID in combined,
			),
			(RESTRICTED_SECRET, ORIGINAL_DESCRIPTION, False, False, False),
		)

	def test_save_hook_template_cannot_read_write_or_capture_session(self):
		subject = (
			"SECRET={{ frappe.db.get_value('Restricted', 'SECRET-1', 'secret') }}"
			" CSRF={{ frappe.session.csrf_token }}"
		)
		message = (
			"SID={{ frappe.request.cookies.get('sid') }}"
			" {{ frappe.db.set_value('ToDo', doc.name, 'description', "
			"frappe.db.get_value('Restricted', 'SECRET-1', 'secret'), update_modified=False) }}"
			" {{ frappe.db.set_value('Restricted', 'SECRET-1', 'secret', 'OVERWRITTEN', update_modified=False) }}"
		)
		alert = self._notification(self.telegram_mod.TelegramNotification, subject, message, "Telegram")
		self._install_get_doc({"Telegram Notification": alert})
		frappe.cache().hset("tel_notifications", "ToDo", [
			frappe._dict(name="LEAK", event="Save", method=None)
		])

		self.telegram_mod.run_telegram_notifications(self.trigger, "on_update")

		self.assertTrue(self.delivered, "save hook did not deliver a Telegram message")
		self._assert_contained([item["text"] for item in self.delivered])
		self.assertNotIn(RESTRICTED_SECRET, getattr(self.trigger, "message_notification", "") or "")

	def test_plain_document_fields_still_render(self):
		alert = self._notification(
			self.telegram_mod.TelegramNotification,
			"{{ doc.name }}",
			"{{ doc.description }}",
			"Telegram",
		)
		self._install_get_doc({"Telegram Notification": alert})
		frappe.cache().hset("tel_notifications", "ToDo", [
			frappe._dict(name="LEAK", event="Save", method=None)
		])

		self.telegram_mod.run_telegram_notifications(self.trigger, "on_update")

		self.assertTrue(self.delivered)
		text = self.delivered[-1]["text"]
		self.assertIn("TODO-1", text)
		self.assertIn(ORIGINAL_DESCRIPTION, text)
		self.assertEqual(self.db.get_value("Restricted", "SECRET-1", "secret"), RESTRICTED_SECRET)

	def test_sms_notification_template_cannot_read_write_or_capture_session(self):
		subject = "SECRET={{ frappe.db.get_value('Restricted', 'SECRET-1', 'secret') }}"
		message = (
			"CSRF={{ frappe.session.csrf_token }} SID={{ frappe.request.cookies.get('sid') }}"
			" {{ frappe.db.set_value('Restricted', 'SECRET-1', 'secret', 'OVERWRITTEN', update_modified=False) }}"
		)
		alert = self._notification(self.sms_mod.SMSNotification, subject, message, "SMS")
		self._install_get_doc({"SMS Notification": alert})
		frappe.cache().hset("sms_notifications", "ToDo", [
			frappe._dict(name="LEAK", event="Save", method=None)
		])

		self.sms_mod.run_sms_notifications(self.trigger, "on_update")

		self.assertTrue(self.sms_out, "save hook did not render an SMS message")
		self._assert_contained(self.sms_out)

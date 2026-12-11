# -*- coding: utf-8 -*-
"""Get Chat ID must keep pairing when Telegram sends updates with no message.

These tests fail while get_chat_id_button and TelegramUserSettings.get_chat_id
read update.message.text for every update and call getUpdates without an offset.
They pass once messageless updates are skipped and a consumed offset is confirmed.

The queue stand-in applies the getUpdates rules from the Telegram Bot API
(core.telegram.org/bots/api#getupdates): omitting offset returns the earliest
unconfirmed updates and confirms nothing; an offset confirms every update whose
update_id is lower than that offset; limit is an integer from 1 to 100.
python-telegram-bot 13.4.1 parses those payloads and only forwards offset when
the caller passes one (telegram/bot.py get_updates).
"""
from __future__ import unicode_literals

import copy
import sys
import types
import unittest
from unittest import mock

import telegram
from telegram.error import TelegramError
from telegram.utils.request import Request


# Obvious placeholder. Bot._validate_token only checks the shape; requests never leave this process.
BOT_TOKEN_PLACEHOLDER = "000:placeholder-not-a-real-token"
PAIRING_TOKEN = "pairing-token"
SETTINGS_NAME = "Test Telegram Settings"
USER_CHAT_ID = 424242
OTHER_CHAT_ID = 111
ATTACKER_CHAT_ID = 666
DECOY_CHAT_ID = 777
CHANNEL_CHAT_ID = -100123


def _install_frappe_stub():
	if "frappe" in sys.modules:
		return
	frappe_mod = types.ModuleType("frappe")

	def whitelist(*args, **kwargs):
		def decorator(fn):
			return fn
		if len(args) == 1 and callable(args[0]) and not kwargs:
			return args[0]
		return decorator

	frappe_mod.whitelist = whitelist
	frappe_mod.db = types.SimpleNamespace(
		get_value=lambda *args, **kwargs: BOT_TOKEN_PLACEHOLDER
	)
	model = types.ModuleType("frappe.model")
	document = types.ModuleType("frappe.model.document")

	class Document(object):
		def __init__(self, *args, **kwargs):
			pass

	document.Document = Document
	model.document = document
	frappe_mod.model = model
	sys.modules["frappe"] = frappe_mod
	sys.modules["frappe.model"] = model
	sys.modules["frappe.model.document"] = document


_install_frappe_stub()

from erpnext_telegram_integration.erpnext_telegram_integration.doctype.telegram_user_settings.telegram_user_settings import (  # noqa: E402
	TelegramUserSettings,
	get_chat_id_button,
)


def _text_message(chat_id, text):
	return {
		"message_id": 1,
		"date": 1600000000,
		"chat": {"id": chat_id, "type": "private"},
		"text": text,
	}


def _message_update(update_id, chat_id, text):
	return {"update_id": update_id, "message": _text_message(chat_id, text)}


def _edited_update(update_id, chat_id, text):
	# An edited message is an Update with edited_message and no message field.
	message = _text_message(chat_id, text)
	message["edit_date"] = 1600000100
	return {"update_id": update_id, "edited_message": message}


def _channel_post_update(update_id, chat_id, text):
	message = _text_message(chat_id, text)
	message["chat"] = {"id": chat_id, "type": "channel"}
	return {"update_id": update_id, "channel_post": message}


class GetUpdatesQueue(object):
	"""In-process stand-in for Telegram's pending-update queue."""

	def __init__(self):
		self.updates = []

	def reset(self, updates):
		self.updates = [copy.deepcopy(update) for update in updates]

	def apply(self, data):
		data = data or {}
		offset = data.get("offset")
		if offset is not None and offset != "":
			offset = int(offset)
			if offset < 0:
				# Negative offset keeps the last |offset| updates and forgets the rest.
				self.updates = self.updates[offset:]
			else:
				self.updates = [
					update for update in self.updates if update["update_id"] >= offset
				]
		if "limit" in data and data["limit"] is not None:
			limit = int(data["limit"])
		else:
			limit = 100
		if limit < 1 or limit > 100:
			raise TelegramError("Bad Request: limit must be between 1 and 100")
		return [copy.deepcopy(update) for update in self.updates[:limit]]


class TestGetChatIdUpdateQueue(unittest.TestCase):
	def setUp(self):
		self.queue = GetUpdatesQueue()
		queue = self.queue

		def post(request, url, data=None, timeout=None):
			if not str(url).endswith("/getUpdates"):
				raise AssertionError("unexpected Telegram method {0}".format(url))
			return queue.apply(data)

		self._patch = mock.patch.object(Request, "post", post)
		self._patch.start()
		self.addCleanup(self._patch.stop)

		import frappe
		self._original_get_value = frappe.db.get_value
		frappe.db.get_value = lambda *args, **kwargs: BOT_TOKEN_PLACEHOLDER
		self.addCleanup(self._restore_get_value)

	def _restore_get_value(self):
		import frappe
		frappe.db.get_value = self._original_get_value

	def pending_ids(self):
		bot = telegram.Bot(BOT_TOKEN_PLACEHOLDER)
		return [update.update_id for update in bot.get_updates(limit=100)]

	def resolve_button(self, token):
		return get_chat_id_button(token, SETTINGS_NAME)

	def resolve_document(self, token):
		doc = TelegramUserSettings.__new__(TelegramUserSettings)
		doc.telegram_settings = SETTINGS_NAME
		doc.telegram_token = token
		doc.telegram_chat_id = None
		doc.get_chat_id()
		return doc.telegram_chat_id

	def _poisoned_page(self):
		"""A normal message, then an edit, then the pairing token, then a decoy."""
		return [
			_message_update(10, OTHER_CHAT_ID, "hello"),
			_edited_update(11, ATTACKER_CHAT_ID, "changed"),
			_message_update(12, USER_CHAT_ID, PAIRING_TOKEN),
			_message_update(13, DECOY_CHAT_ID, "later-noise"),
		]

	def _full_page_then_token(self):
		"""100 messageless updates hide the pairing token from one getUpdates page.

		One of them is a channel post whose text equals the pairing token.
		Only the later message update is the employee's pairing message.
		"""
		updates = []
		for update_id in range(1, 100):
			updates.append(_edited_update(update_id, ATTACKER_CHAT_ID, "noise-{0}".format(update_id)))
		updates.append(_channel_post_update(100, CHANNEL_CHAT_ID, PAIRING_TOKEN))
		updates.append(_message_update(101, USER_CHAT_ID, PAIRING_TOKEN))
		updates.append(_message_update(102, DECOY_CHAT_ID, "later-noise"))
		return updates

	def _assert_pairs_without_leaving_messageless_updates(self, resolve, updates, blocked_ids):
		self.queue.reset(updates)
		self.assertEqual(resolve(PAIRING_TOKEN), USER_CHAT_ID)
		pending = self.pending_ids()
		for update_id in blocked_ids:
			self.assertNotIn(
				update_id,
				pending,
				"update {0} is still unconfirmed: {1}".format(update_id, pending),
			)

	def test_button_edited_update_does_not_block_pairing_and_is_confirmed(self):
		self._assert_pairs_without_leaving_messageless_updates(
			self.resolve_button, self._poisoned_page(), blocked_ids=[11]
		)

	def test_document_edited_update_does_not_block_pairing_and_is_confirmed(self):
		self._assert_pairs_without_leaving_messageless_updates(
			self.resolve_document, self._poisoned_page(), blocked_ids=[11]
		)

	def test_button_full_page_of_messageless_updates_does_not_hide_token(self):
		self._assert_pairs_without_leaving_messageless_updates(
			self.resolve_button,
			self._full_page_then_token(),
			blocked_ids=list(range(1, 101)),
		)

	def test_document_full_page_of_messageless_updates_does_not_hide_token(self):
		self._assert_pairs_without_leaving_messageless_updates(
			self.resolve_document,
			self._full_page_then_token(),
			blocked_ids=list(range(1, 101)),
		)

	def test_button_edited_copy_of_token_is_not_the_pairing_message(self):
		updates = [
			_edited_update(20, ATTACKER_CHAT_ID, PAIRING_TOKEN),
			_message_update(21, USER_CHAT_ID, PAIRING_TOKEN),
			_message_update(22, DECOY_CHAT_ID, "later-noise"),
		]
		self._assert_pairs_without_leaving_messageless_updates(
			self.resolve_button, updates, blocked_ids=[20]
		)

	def test_document_edited_copy_of_token_is_not_the_pairing_message(self):
		updates = [
			_edited_update(20, ATTACKER_CHAT_ID, PAIRING_TOKEN),
			_message_update(21, USER_CHAT_ID, PAIRING_TOKEN),
			_message_update(22, DECOY_CHAT_ID, "later-noise"),
		]
		self._assert_pairs_without_leaving_messageless_updates(
			self.resolve_document, updates, blocked_ids=[20]
		)

	def test_button_plain_message_still_pairs(self):
		self.queue.reset([
			_message_update(1, OTHER_CHAT_ID, "hello"),
			_message_update(2, USER_CHAT_ID, PAIRING_TOKEN),
		])
		self.assertEqual(self.resolve_button(PAIRING_TOKEN), USER_CHAT_ID)

	def test_document_plain_message_still_pairs(self):
		self.queue.reset([
			_message_update(1, OTHER_CHAT_ID, "hello"),
			_message_update(2, USER_CHAT_ID, PAIRING_TOKEN),
		])
		self.assertEqual(self.resolve_document(PAIRING_TOKEN), USER_CHAT_ID)


if __name__ == "__main__":
	unittest.main()

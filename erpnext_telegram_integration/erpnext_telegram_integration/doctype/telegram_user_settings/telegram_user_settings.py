# -*- coding: utf-8 -*-
# Copyright (c) 2019, Youssef Restom and contributors
# For license information, please see license.txt

from __future__ import unicode_literals
import frappe
from frappe.model.document import Document
import telegram
import binascii
import os


GET_UPDATES_LIMIT = 100
# Bounds one lookup's requests; later lookups resume after the confirmed offset.
MAX_GET_UPDATES_PAGES = 20


def find_pairing_chat_id(bot_token, pairing_token):
	"""Return the chat id that sent pairing_token, confirming every update read.

	getUpdates without an offset confirms nothing, so each read page is
	confirmed by passing the next update_id as offset. Updates without a
	message text (edits, channel posts, callbacks, media) are skipped.
	"""
	if not pairing_token:
		return None
	bot = telegram.Bot(token = bot_token)
	offset = None
	for _ in range(MAX_GET_UPDATES_PAGES):
		updates = bot.get_updates(offset = offset, limit = GET_UPDATES_LIMIT)
		if not updates:
			return None
		for u in updates:
			offset = u.update_id + 1
			message = u.message
			if message is None or message.text is None:
				continue
			if message.text == pairing_token:
				bot.get_updates(offset = offset, limit = 1)
				return message.chat_id
	bot.get_updates(offset = offset, limit = 1)
	return None


class TelegramUserSettings(Document):
	

	def validate(self):
		pass


	def get_token_settings(self):
		return frappe.db.get_value('Telegram Settings', self.telegram_settings,'telegram_token')


	def get_chat_id(self):
		self.telegram_chat_id = find_pairing_chat_id(self.get_token_settings(), self.telegram_token)




@frappe.whitelist()
def generate_telegram_token(is_group_chat):
	if int(is_group_chat) == 1:
		return "/"+ binascii.hexlify(os.urandom(19)).decode()
	else:
		return binascii.hexlify(os.urandom(20)).decode()

@frappe.whitelist()
def get_chat_id_button(telegram_token, telegram_settings):
	telegram_token_bot = frappe.db.get_value('Telegram Settings', telegram_settings,'telegram_token')
	return find_pairing_chat_id(telegram_token_bot, telegram_token)
